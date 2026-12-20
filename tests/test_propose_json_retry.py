"""Propose-level JSON resilience: retry once on unparseable provider JSON."""

import unittest
from unittest.mock import patch

from hunter350 import engineering_agent as agent

VALID = '{"files": [], "summary": "s"}'


class ProposeRetryTests(unittest.TestCase):
    def test_retry_succeeds_after_one_bad_response(self):
        annotations = []
        calls = []
        with patch.object(agent, "_provider_call",
                          side_effect=lambda p: (calls.append(p) or ("junk", "freepi"))
                          if len(calls) == 0 else (calls.append(p) or (VALID, "freepi"))), \
             patch.object(agent, "_emit_annotation", lambda *a: annotations.append(a)):
            proposal, provider = agent._propose_provider_call("PROMPT")
        self.assertEqual(proposal, {"files": [], "summary": "s"})
        self.assertEqual(provider, "freepi")
        self.assertEqual(len(calls), 2)
        self.assertNotIn("STRICT FORMAT REMINDER", calls[0])
        self.assertIn("STRICT FORMAT REMINDER", calls[1])
        self.assertEqual(annotations[0][0], "notice")

    def test_second_failure_raises_with_head_and_tail(self):
        bad = '{"summary":"unescaped " quote here' + "x" * 400
        with patch.object(agent, "_provider_call", return_value=(bad, "freepi")), \
             patch.object(agent, "_emit_annotation", lambda *a: None):
            with self.assertRaises(agent.EngineeringError) as ctx:
                agent._propose_provider_call("PROMPT")
        message = str(ctx.exception)
        self.assertIn("len=", message)
        self.assertIn("head:", message)
        self.assertIn("tail:", message)

    def test_invalid_json_message_reports_length_head_and_tail(self):
        bad = "junk " + "y" * 500
        with self.assertRaises(agent.EngineeringError) as ctx:
            agent._json_response(bad)
        self.assertIn("len=505", str(ctx.exception))
        self.assertIn("tail:", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()

class ReviewPromptFactTests(unittest.TestCase):
    def test_review_prompt_states_the_research_artifact_fact(self):
        import json
        import tempfile
        from pathlib import Path
        metadata = {
            "summary": "s", "provider": "stub", "changes": ["research/x.json"],
            "tests_to_run": [], "risks": [], "expected_behavior": "",
            "validated": True, "reviewed": False, "review_provider": "stub",
            "review_summary": "", "review_findings": [],
        }
        captured = {}

        def fake_call(prompt):
            captured["prompt"] = prompt
            return json.dumps({"decision": "approve", "findings": [], "summary": "ok"}), "stub"

        with tempfile.TemporaryDirectory() as tmp:
            meta_path = Path(tmp) / "m.json"
            meta_path.write_text(json.dumps(metadata))
            with patch.object(agent, "METADATA", meta_path), \
                 patch.object(agent, "_run", return_value="+ diff line"), \
                 patch.object(agent, "_provider_call", side_effect=fake_call), \
                 patch.object(agent, "_json_response",
                              side_effect=lambda raw: json.loads(raw)):
                agent.review()
        self.assertIn("research/public-research-run-*.json", captured["prompt"])
        self.assertIn("written by the propose pipeline itself", captured["prompt"])
        self.assertIn("still review any model-authored changes", captured["prompt"])
