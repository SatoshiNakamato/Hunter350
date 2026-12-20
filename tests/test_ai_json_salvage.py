"""Tolerant parsing for truncated or lightly corrupted provider JSON output."""
import json
import unittest

from hunter350.ai_analysis import _json_repair_candidates, _loads_with_salvage


class JsonSalvageTests(unittest.TestCase):
    def test_valid_json_passes_through_untouched(self):
        parsed, salvaged = _loads_with_salvage('{"recommendations": [{"a": 1}]}')
        self.assertEqual(parsed, {"recommendations": [{"a": 1}]})
        self.assertFalse(salvaged)

    def test_truncated_string_salvages_completed_records(self):
        raw = '{"recommendations": [{"endpoint": "https://a.test/1"}, {"endpoint": "https://a.test/2-trunc'
        parsed, salvaged = _loads_with_salvage(raw)
        self.assertTrue(salvaged)
        self.assertEqual(parsed["recommendations"], [{"endpoint": "https://a.test/1"}])

    def test_truncation_mid_second_object_keeps_first_item(self):
        raw = '{"recommendations": [{"endpoint": "https://a.test/1", "priority": "P1"}, {"endpoint": "x", "priority": '
        parsed, salvaged = _loads_with_salvage(raw)
        self.assertTrue(salvaged)
        self.assertEqual(len(parsed["recommendations"]), 1)
        self.assertEqual(parsed["recommendations"][0]["priority"], "P1")

    def test_corrupted_delimiter_salvages_longest_parseable_prefix(self):
        raw = '{"recommendations": [{"endpoint": "https://a.test/1"}], "extra": "bad" content here }'
        parsed, salvaged = _loads_with_salvage(raw)
        self.assertTrue(salvaged)
        self.assertEqual(parsed["recommendations"], [{"endpoint": "https://a.test/1"}])

    def test_nested_structures_are_closed_at_the_right_depth(self):
        raw = '{"recommendations": [{"validation_steps": ["a", "b"]}, {"validation_steps": ["cut'
        parsed, salvaged = _loads_with_salvage(raw)
        self.assertTrue(salvaged)
        self.assertEqual(parsed["recommendations"][0]["validation_steps"], ["a", "b"])

    def test_unparseable_input_still_raises_the_original_error(self):
        with self.assertRaises(json.JSONDecodeError):
            _loads_with_salvage("not json at all")
        with self.assertRaises(json.JSONDecodeError):
            _loads_with_salvage('{"recommendations": [')

    def test_escaped_quotes_inside_strings_do_not_confuse_the_scanner(self):
        raw = '{"recommendations": [{"note": "say \\"hi\\" now"}, {"note": "trunc'
        parsed, salvaged = _loads_with_salvage(raw)
        self.assertTrue(salvaged)
        self.assertEqual(parsed["recommendations"], [{"note": 'say "hi" now'}])

    def test_raw_control_characters_inside_strings_are_tolerated(self):
        parsed, salvaged = _loads_with_salvage(
            '{"recommendations": [{"note": "line1\nline2"}]}'
        )
        self.assertFalse(salvaged)
        self.assertEqual(parsed["recommendations"][0]["note"], "line1\nline2")


    def test_repair_candidates_prefer_the_longest_prefix(self):
        candidates = _json_repair_candidates('{"a": [1, 2], "b": {"c": 3}')
        self.assertEqual(candidates[0], '{"a": [1, 2], "b": {"c": 3}}')


if __name__ == "__main__":
    unittest.main()
