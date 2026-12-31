"""Autonomous signup research remains scoped, non-creating, and captcha-neutral."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from hunter350.autonomous import _discover_registration_configuration
from hunter350.research_memory import ResearchMemory


class _Response:
    status = 200

    def __init__(self):
        self.headers = {"Content-Type": "text/html"}

    def read(self, limit=-1):
        body = b'<form action="/signup"><input name="email"></form>'
        return body[:limit] if limit > 0 else body

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False


class _Opener:
    def __init__(self):
        self.requests = []

    def open(self, request, timeout=8):
        self.requests.append({"url": request.full_url, "method": request.get_method(),
                              "data": request.data})
        return _Response()


class SignupDiscoveryNoCreationE2ETests(unittest.TestCase):
    def test_orchestrator_discovers_owned_scope_seed_without_account_creation(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(str(Path(directory) / "research.json"))
            memory.record_registration_candidates("signup-demo", [{
                "endpoint": "https://signup.example.test/signup", "fields": ["email"],
            }])
            program = {"handle": "signup-demo", "research_eligible": True,
                "policy": "Automated scanning is permitted.",
                "_scope": [{"id": "signup", "attributes": {
                    "asset_type": "DOMAIN", "asset_identifier": "signup.example.test",
                    "eligible_for_submission": True, "eligible_for_bounty": False,
                    "reference": "signup-scope",
                    "instruction": "Automated scanning is permitted.",
                }}]}
            opener = _Opener()
            with patch("hunter350.registration_discovery.safe_https_opener",
                       return_value=opener), \
                 patch("hunter350.registration_discovery.time.sleep"), \
                 patch("hunter350.autonomous._provisioning_needed",
                       side_effect=AssertionError("discovery must not provision accounts")), \
                 patch("hunter350.registration.provision_configured_program_accounts",
                       side_effect=AssertionError("discovery must not create accounts")):
                result = _discover_registration_configuration(
                    "signup-demo", {"origins": ["signup.example.test"]},
                    memory, program=program,
                )

        self.assertEqual(result["status"], "DISCOVERED")
        self.assertTrue(result["endpoint"].startswith("https://signup.example.test/"))
        self.assertGreater(result["requests"], 0)
        self.assertTrue(opener.requests)
        self.assertTrue(all(request["method"] in {"GET", "HEAD", "OPTIONS"}
                            and request["data"] is None for request in opener.requests),
                        opener.requests)
        # hCaptcha/account verification fields remain metadata; discovery never
        # submits a form, solves a challenge, or converts discovery into signup.
        self.assertFalse(any(request["method"] == "POST" for request in opener.requests))


if __name__ == "__main__":
    unittest.main()
