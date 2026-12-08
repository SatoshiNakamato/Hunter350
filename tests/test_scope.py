import unittest
from hunter350.scope import ScopeError, validate_target


class ScopeTests(unittest.TestCase):
    def test_accepts_exact_allowed_host(self):
        self.assertEqual(validate_target("api.hookdeck.com"), "api.hookdeck.com")

    def test_accepts_https_root_url(self):
        self.assertEqual(validate_target("https://dashboard.hookdeck.com/"), "dashboard.hookdeck.com")

    def test_rejects_out_of_scope(self):
        with self.assertRaises(ScopeError):
            validate_target("https://events.hookdeck.com")

    def test_rejects_mcp(self):
        with self.assertRaises(ScopeError):
            validate_target("mcp.hookdeck.com")

    def test_rejects_wildcard(self):
        with self.assertRaises(ScopeError):
            validate_target("https://*.hookdeck.com")


if __name__ == "__main__":
    unittest.main()
