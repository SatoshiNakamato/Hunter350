"""Tolerant proposal JSON parsing for the engineering agent."""
import unittest

from hunter350.engineering_agent import _json_response


class JsonResponseTests(unittest.TestCase):
    def test_plain_object_parses(self):
        self.assertEqual(_json_response('{"summary": "s", "files": []}'), {"summary": "s", "files": []})

    def test_prose_wrapped_object_parses(self):
        raw = "Here is my proposal:\n" + '{"summary": "wrapped", "files": []}' + "\nHope this helps!"
        self.assertEqual(_json_response(raw)["summary"], "wrapped")

    def test_fenced_object_parses(self):
        raw = "```json\n" + '{"summary": "fenced", "files": []}' + "\n```"
        self.assertEqual(_json_response(raw)["summary"], "fenced")

    def test_truncated_tail_is_salvaged(self):
        raw = '{"summary": "trunc", "files": [{"path": "research/notes.md", "content": "x"}], "risks": ["a", "b"'
        self.assertEqual(_json_response(raw)["summary"], "trunc")

    def test_raw_control_character_inside_strings_parses(self):
        # Live failure shape: the model emitted a literal newline inside the
        # summary string, which strict JSON parsing rejects.
        raw = '{"summary": "line1\nline2 rest", "files": []}'
        self.assertEqual(_json_response(raw)["summary"], "line1\nline2 rest")
        raw_tab = '{"summary": "col1\tcol2", "files": []}'
        self.assertEqual(_json_response(raw_tab)["summary"], "col1\tcol2")

    def test_unparseable_response_raises_with_a_bounded_head(self):
        with self.assertRaisesRegex(Exception, "LLM returned invalid JSON"):
            _json_response("not json at all, sorry")


if __name__ == "__main__":
    unittest.main()
