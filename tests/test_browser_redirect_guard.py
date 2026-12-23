"""CDP response interception prevents Chromium from following redirects."""
import unittest

from hunter350.browser import _install_browser_redirect_guard


class FakeSession:
    def __init__(self):
        self.commands = []
        self.handlers = {}

    def send(self, method, params=None):
        self.commands.append((method, params or {}))

    def on(self, event, callback):
        self.handlers[event] = callback

    def emit(self, event, payload):
        self.handlers[event](payload)

    def detach(self):
        pass


class FakeContext:
    def __init__(self):
        self.session = FakeSession()

    def new_cdp_session(self, _page):
        return self.session


class BrowserRedirectGuardTests(unittest.TestCase):
    def test_redirect_response_is_aborted_before_follow(self):
        context = FakeContext()
        state = {"blocked_redirects": 0}
        session = _install_browser_redirect_guard(context, object(), state)
        session.emit("Fetch.requestPaused", {
            "requestId": "redirect-1", "responseStatusCode": 302,
        })
        self.assertEqual(state["blocked_redirects"], 1)
        self.assertIn(
            ("Fetch.failRequest", {"requestId": "redirect-1", "errorReason": "Aborted"}),
            session.commands,
        )

    def test_non_redirect_response_is_continued(self):
        context = FakeContext()
        state = {"blocked_redirects": 0}
        session = _install_browser_redirect_guard(context, object(), state)
        session.emit("Fetch.requestPaused", {
            "requestId": "response-1", "responseStatusCode": 200,
        })
        self.assertEqual(state["blocked_redirects"], 0)
        self.assertIn(
            ("Fetch.continueResponse", {"requestId": "response-1"}),
            session.commands,
        )

    def test_response_interception_is_enabled_at_response_stage(self):
        context = FakeContext()
        _install_browser_redirect_guard(context, object(), {})
        self.assertEqual(
            context.session.commands[0],
            ("Fetch.enable", {"patterns": [{"urlPattern": "*", "requestStage": "Response"}]}),
        )


if __name__ == "__main__":
    unittest.main()
