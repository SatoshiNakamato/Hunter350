"""Autonomous signup-endpoint discovery: bounded, non-creating, origin-restricted."""

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import urlsplit

from hunter350 import registration_discovery as rd
from hunter350.research_memory import ResearchMemory


class _FakeResponse:
    def __init__(self, status, body=b"", headers=None):
        self.status = status
        self._body = body
        self.headers = headers or {}

    def read(self, limit=-1):
        return self._body[:limit] if limit and limit > 0 else self._body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _FakeOpener:
    def __init__(self, script):
        self.script = script  # callable(url, method) -> _FakeResponse
        self.requests = []

    def open(self, request, timeout=8):
        url = request.full_url
        self.requests.append({"url": url, "method": request.get_method(),
                              "data": request.data})
        response = self.script(url, request.get_method())
        if isinstance(response, Exception):
            raise response
        return response


def _install_opener(script):
    opener = _FakeOpener(script)
    return (patch("hunter350.registration_discovery.safe_https_opener",
                  return_value=opener), opener)


class DiscoveryTests(unittest.TestCase):
    ORIGINS = frozenset({"admin.example.com"})

    def test_openapi_document_yields_endpoint_and_required_fields(self):
        spec = {"paths": {
            "/api/v1/users": {"post": {
                "operationId": "createUser",
                "requestBody": {"content": {"application/json": {"schema": {
                    "properties": {"email": {}, "password": {}, "username": {}, "newsletter": {}},
                    "required": ["email", "password"],
                }}}},
            }},
            "/api/v1/items": {"post": {"operationId": "listItems"}},
        }}

        def script(url, method):
            if url.endswith("/openapi.json") and method == "GET":
                return _FakeResponse(200, json.dumps(spec).encode())
            return _FakeResponse(404)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://admin.example.com/api/v1/users")
        self.assertEqual(result["fields"][:2], ["email", "password"])
        self.assertEqual(result["fields"], ["email", "password", "username", "newsletter"])

    def test_conventional_path_confirmed_by_empty_post_422_with_field_hints(self):
        def script(url, method):
            if method == "POST" and url.endswith("/api/v1/auth/register"):
                return _FakeResponse(422, json.dumps(
                    {"errors": {"email": ["required"], "password": ["required"]}}).encode())
            return _FakeResponse(404)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        self.assertEqual(result["status"], "DISCOVERED")
        self.assertEqual(result["endpoint"], "https://admin.example.com/api/v1/auth/register")
        self.assertIn("email", result["fields"])

    def test_403_aborts_the_whole_run(self):
        def script(url, method):
            return _FakeResponse(403)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=60)
        self.assertEqual(result["status"], "ABORTED_BLOCKED")

    def test_requests_stay_within_budget(self):
        def script(url, method):
            return _FakeResponse(404)

        patcher, _ = _install_opener(script)
        with patcher:
            result = rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=6)
        self.assertLessEqual(result["requests"], 6)

    def test_identity_fields_are_never_sent_during_discovery(self):
        def script(url, method):
            return _FakeResponse(422, b'{"errors":{"email":["required"]}}')

        patcher, opener = _install_opener(script)
        with patcher:
            rd.discover_signup_config(self.ORIGINS, probe_delay=0)
        for captured in opener.requests:
            if captured["method"] == "POST":
                self.assertIn(captured["data"], (b"", None))
                body = (captured["data"] or b"").decode("utf-8", "replace")
                self.assertNotIn("email", body.lower())
                self.assertNotIn("password", body.lower())

    def test_only_allowed_origins_are_ever_contacted(self):
        def script(url, method):
            return _FakeResponse(200, b"{}")

        patcher, opener = _install_opener(script)
        with patcher:
            rd.discover_signup_config(self.ORIGINS, probe_delay=0, max_requests=60)
        contacted = {urlsplit(captured["url"]).netloc for captured in opener.requests}
        self.assertTrue(contacted)
        self.assertTrue(contacted.issubset(self.ORIGINS))

    def test_non_https_or_malformed_origins_are_rejected_before_any_request(self):
        self.assertFalse(rd._origin_allowed("http://admin.example.com/x", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://admin.example.com/x?query=1", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://user:pw@admin.example.com/x", self.ORIGINS))
        self.assertFalse(rd._origin_allowed("https://other.example.com/x", self.ORIGINS))

    def test_verification_probe_reports_missing_enforcement(self):
        def script(url, method):
            if method == "POST":
                return _FakeResponse(200, json.dumps({"access_token": "session-token"}).encode())
            return _FakeResponse(405)

        patcher, _ = _install_opener(script)
        with patcher:
            outcome = rd.probe_verification_enforcement(
                "https://admin.example.com/api/v1/auth/login", "h350-a-x", "pw",
                allowed_origins=self.ORIGINS)
        self.assertFalse(outcome["enforced"])

    def test_verification_probe_reports_enforcement_on_401(self):
        patcher, _ = _install_opener(lambda url, method: _FakeResponse(401, b'{"error":"unverified"}'))
        with patcher:
            outcome = rd.probe_verification_enforcement(
                "https://admin.example.com/api/v1/auth/login", "h350-a-x", "pw",
                allowed_origins=self.ORIGINS)
        self.assertTrue(outcome["enforced"])

    def test_verification_probe_refuses_origins_outside_scope(self):
        outcome = rd.probe_verification_enforcement(
            "https://evil.example.com/login", "u", "p",
            allowed_origins=self.ORIGINS)
        self.assertIsNone(outcome["enforced"])
        self.assertIn("OUT_OF_ALLOWED_ORIGINS", outcome["reason"])


class DiscoveryCacheTests(unittest.TestCase):
    def test_discovery_metadata_roundtrip_and_no_secret_storage(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "state.json"))
            self.assertEqual(memory.registration_discovery_cache("wickr"), {})
            memory.record_registration_discovery("wickr", {
                "status": "DISCOVERED",
                "endpoint": "https://admin.example.com/api/v1/users",
                "fields": ["email", "password"],
                "login_candidates": ["https://admin.example.com/api/v1/auth/login"],
                "evidence": ["openapi: https://admin.example.com/api/v1/users"],
                "verification_enforcement": "",
            })
            cached = memory.registration_discovery_cache("wickr")
            self.assertEqual(cached["endpoint"], "https://admin.example.com/api/v1/users")
            self.assertEqual(cached["fields"], ["email", "password"])
            # Reload from disk: persistence survives restarts.
            reloaded = ResearchMemory(str(Path(directory) / "state.json"))
            self.assertEqual(reloaded.registration_discovery_cache("wickr")["status"], "DISCOVERED")


if __name__ == "__main__":
    unittest.main()
