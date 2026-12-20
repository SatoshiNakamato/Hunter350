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

class ProposeDiscardTests(unittest.TestCase):
    def _propose_env(self, tmp, files):
        import json as _json
        from pathlib import Path
        proposal = {"summary": "try", "provider": "stub", "files": files,
                    "tests_to_run": [], "risks": [], "expected_behavior": ""}
        responses = iter([
            ("unparseable junk", "freepi"),
            (_json.dumps(proposal), "freepi"),
        ])

        def fake_call(prompt):
            return next(responses)

        meta_path = Path(tmp) / "m.json"
        return fake_call, meta_path

    def test_protected_path_proposal_is_discarded_not_fatal(self):
        import tempfile
        from pathlib import Path
        annotations = []
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fake_call, meta_path = self._propose_env(root, [
                {"path": "hunter350/autonomous.py", "content": "x = 1\n"}])
            with tempfile.TemporaryDirectory() as rtmp:
                research_dir = Path(rtmp) / "research"
                research_dir.mkdir()
                with patch.dict(agent.os.environ, {"GITHUB_RUN_ID": "pp1"}, clear=False), \
                     patch.object(agent, "ROOT", Path(rtmp)), \
                     patch.object(agent, "METADATA", meta_path), \
                     patch.object(agent, "_task", return_value="fix"), \
                     patch.object(agent, "_repository_context", return_value="ctx"), \
                     patch("hunter350.public_research.search_public_research",
                           return_value={"results": []}), \
                     patch.object(agent, "_provider_call", side_effect=fake_call), \
                     patch.object(agent, "_emit_annotation",
                                  lambda *a: annotations.append(a)):
                    exit_code = agent.propose()
                import json
                metadata = json.loads(meta_path.read_text())
        self.assertEqual(exit_code, 0)
        self.assertEqual(metadata["changes"], [])
        self.assertFalse(metadata["reviewed"])
        guard = [a for a in annotations if "propose-time policy guard" in a[1]]
        self.assertTrue(guard)
        self.assertEqual(guard[0][0], "notice")

    def test_review_skips_when_no_changes(self):
        import json
        import tempfile
        from pathlib import Path
        annotations = []
        with tempfile.TemporaryDirectory() as tmp:
            metadata = {"summary": "s", "changes": [], "validated": False}
            meta_path = Path(tmp) / "m.json"
            meta_path.write_text(json.dumps(metadata))
            with patch.object(agent, "METADATA", meta_path), \
                 patch.object(agent, "_emit_annotation",
                              lambda *a: annotations.append(a)):
                exit_code = agent.review()
        self.assertEqual(exit_code, 0)
        self.assertIn("review skipped", annotations[0][1])

class NoModelChangesTests(unittest.TestCase):
    def test_research_only_proposal_publishes_nothing(self):
        import json
        import tempfile
        from pathlib import Path
        annotations = []
        proposal = {"summary": "no justified improvement", "files": [],
                    "tests_to_run": [], "risks": [], "expected_behavior": ""}
        responses = iter([(json.dumps(proposal), "freepi")])
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            with tempfile.TemporaryDirectory() as rtmp:
                (Path(rtmp) / "research").mkdir()
                meta_path = root / "m.json"
                with patch.dict(agent.os.environ, {"GITHUB_RUN_ID": "pp2"}, clear=False), \
                     patch.object(agent, "ROOT", Path(rtmp)), \
                     patch.object(agent, "METADATA", meta_path), \
                     patch.object(agent, "_task", return_value="fix"), \
                     patch.object(agent, "_repository_context", return_value="ctx"), \
                     patch("hunter350.public_research.search_public_research",
                           return_value={"results": []}), \
                     patch.object(agent, "_provider_call",
                                  side_effect=lambda p: next(responses)), \
                     patch.object(agent, "_emit_annotation",
                                  lambda *a: annotations.append(a)), \
                     patch.object(agent, "_run", return_value=""):
                    exit_code = agent.propose()
                metadata = json.loads(meta_path.read_text())
        self.assertEqual(exit_code, 0)
        self.assertEqual(metadata["changes"], [])
        self.assertTrue(any("no model-authored changes" in a[1] for a in annotations))
