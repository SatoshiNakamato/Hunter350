import unittest
from hunter350.hackerone import _minimum_bounty, _program, format_digest


class HackerOneDiscoveryTests(unittest.TestCase):
    def test_accepts_open_public_bounty_program(self):
        row = {"attributes": {
            "handle": "example", "name": "Example", "state": "public_mode",
            "submission_state": "open", "offers_bounties": True, "open_scope": True,
            "currency": "usd", "minimum_bounty": 25,
        }}
        result = _program(row)
        self.assertEqual(result["handle"], "example")
        self.assertEqual(result["minimum_bounty"], 25)


    def test_includes_public_defined_scope_program(self):
        row = {"attributes": {
            "handle": "defined-scope", "name": "Defined Scope", "state": "public_mode",
            "submission_state": "open", "offers_bounties": True, "open_scope": False,
        }}
        result = _program(row)
        self.assertIsNotNone(result)
        self.assertFalse(result["open_scope"])

    def test_excludes_closed_program(self):
        row = {"attributes": {"handle": "closed", "state": "public_mode",
            "submission_state": "closed", "offers_bounties": True, "open_scope": True}}
        self.assertIsNone(_program(row))

    def test_excludes_private_program(self):
        row = {"attributes": {"handle": "private", "state": "limited",
            "submission_state": "open", "offers_bounties": True, "open_scope": True}}
        self.assertIsNone(_program(row))

    def test_minimum_not_disclosed_is_none(self):
        self.assertIsNone(_minimum_bounty({}, {}))

    def test_reads_bounty_table_low_tier(self):
        rel = {"bounty_table": {"data": {"attributes": {"low": 50}}}}
        self.assertEqual(_minimum_bounty({}, rel), 50.0)

    def test_digest_labels_unknown_minimum(self):
        body = format_digest([{"name": "Example", "handle": "example",
            "currency": "USD", "minimum_bounty": None, "offers_bounties": True,
            "open_scope": True, "url": "https://hackerone.com/example", "policy": ""}])
        self.assertIn("Minimum not disclosed", body)
        self.assertIn("DISCOVERY ONLY", body)


if __name__ == "__main__":
    unittest.main()
