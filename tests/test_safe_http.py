"""Tests for public-only DNS-pinned HTTPS transport."""
import socket
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError
from urllib.request import Request

from hunter350.safe_http import (
    _PinnedHTTPSConnection,
    resolve_public_https_target,
    safe_https_opener,
    user_agent_for_url,
)


def _answer(ip, port=443):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


class SafeHttpTests(unittest.TestCase):
    def test_rejects_private_and_reserved_addresses(self):
        for address in ("127.0.0.1", "10.0.0.8", "169.254.169.254", "192.168.1.2"):
            with self.subTest(address=address), patch(
                "hunter350.safe_http.socket.getaddrinfo", return_value=_answer(address)
            ), self.assertRaises(URLError):
                resolve_public_https_target("https://target.example/")

    def test_dns_preflight_error_preserves_safe_failure_reason(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            side_effect=socket.gaierror("Name or service not known"),
        ):
            with self.assertRaises(URLError) as raised:
                safe_https_opener("https://api.groq.com/openai/v1/chat/completions")
        self.assertIn("gaierror", str(raised.exception))
        self.assertIn("Name or service not known", str(raised.exception))

    def test_rejects_mixed_public_and_private_dns_answers(self):
        answers = _answer("93.184.216.34") + _answer("10.0.0.4")
        with patch("hunter350.safe_http.socket.getaddrinfo", return_value=answers):
            with self.assertRaises(URLError):
                resolve_public_https_target("https://target.example/")

    def test_rejects_empty_userinfo_zero_port_and_control_character_urls(self):
        for url in (
            "https://@target.example/", "https://target.example:0/",
            "https://target.example/ok\\nhttps://evil.example/",
            "https://target.example/path\\\\..\\\\admin",
        ):
            with self.subTest(url=url), self.assertRaises(URLError):
                resolve_public_https_target(url)

    def test_rejects_private_ipv4_embedded_in_nat64(self):
        self.assertFalse(__import__("hunter350.safe_http", fromlist=["_is_public_ip"])._is_public_ip(
            "64:ff9b::a9fe:a9fe"
        ))
        self.assertFalse(__import__("hunter350.safe_http", fromlist=["_is_public_ip"])._is_public_ip(
            "::ffff:169.254.169.254"
        ))

    def test_rejects_credentials_and_nonstandard_ports(self):
        for url in (
            "https://user:pass@target.example/",
            "https://target.example:8443/",
        ):
            with self.subTest(url=url), self.assertRaises(URLError):
                resolve_public_https_target(url)

    def test_allows_public_http_default_port_and_pins_the_connection(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34", 80),
        ):
            self.assertEqual(
                resolve_public_https_target("http://target.example/"),
                ("target.example", "93.184.216.34", 80),
            )
            opener = safe_https_opener("http://target.example/path")
        pinned = next(handler for handler in opener.handlers
                      if type(handler).__name__ == "_PinnedHTTPHandler")
        self.assertEqual(pinned._pinned_host, "target.example")
        self.assertEqual(pinned._pinned_ip, "93.184.216.34")
        self.assertEqual(pinned._pinned_port, 80)

    def test_http_connection_uses_pinned_ip_without_dns_relookup(self):
        connection = __import__("hunter350.safe_http", fromlist=["_PinnedHTTPConnection"])._PinnedHTTPConnection(
            "target.example", pinned_ip="93.184.216.34", timeout=4
        )
        raw_socket = unittest.mock.Mock()
        with patch("hunter350.safe_http.socket.create_connection", return_value=raw_socket) as connect:
            connection.connect()
        connect.assert_called_once_with(("93.184.216.34", 80), 4, None)
        self.assertIs(connection.sock, raw_socket)

    def test_opener_pins_the_public_address_and_disables_environment_proxies(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            opener = safe_https_opener("https://target.example/path")
        pinned = next(handler for handler in opener.handlers
                      if type(handler).__name__ == "_PinnedHTTPSHandler")
        self.assertEqual(pinned._pinned_host, "target.example")
        self.assertEqual(pinned._pinned_ip, "93.184.216.34")
        self.assertFalse(any(type(handler).__name__ == "ProxyHandler"
                             for handler in opener.handlers))
        default_transport_handlers = {
            "HTTPHandler", "HTTPSHandler", "HTTPRedirectHandler", "FTPHandler",
            "FileHandler", "DataHandler", "UnknownHandler",
        }
        self.assertFalse(default_transport_handlers.intersection(
            type(handler).__name__ for handler in opener.handlers
        ))

    def test_https_handler_uses_context_without_private_check_hostname_attribute(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            opener = safe_https_opener("https://target.example/path")
        handler = next(
            item for item in opener.handlers
            if type(item).__name__ == "_PinnedHTTPSHandler"
        )
        self.assertFalse(hasattr(handler, "_check_hostname"))
        marker = object()
        with patch.object(handler, "do_open", return_value=marker) as do_open:
            result = handler.https_open(Request("https://target.example/path"))
        self.assertIs(result, marker)
        self.assertIs(do_open.call_args.kwargs["context"], handler._context)
        self.assertNotIn("check_hostname", do_open.call_args.kwargs)

    def test_connection_uses_the_pinned_ip_without_resolving_hostname_again(self):
        context = Mock()
        connection = _PinnedHTTPSConnection(
            "target.example", pinned_ip="93.184.216.34",
            timeout=4, context=context,
        )
        raw_socket = unittest.mock.Mock()
        wrapped_socket = unittest.mock.Mock()
        context.wrap_socket.return_value = wrapped_socket
        with patch("hunter350.safe_http.socket.create_connection", return_value=raw_socket) as connect:
            connection.connect()
        connect.assert_called_once_with(("93.184.216.34", 443), 4, None)
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="target.example")
        self.assertIs(connection.sock, wrapped_socket)

    def test_required_program_user_agent_configuration_error_is_not_silenced(self):
        from hunter350.program_library import ProgramLibraryError

        with patch("hunter350.program_library.load_programs",
                   side_effect=ProgramLibraryError("required User-Agent missing")):
            with self.assertRaises(ProgramLibraryError):
                user_agent_for_url("https://admin.wickr.com/", "generic-fallback")

    def test_program_user_agent_is_selected_only_for_exact_eligible_scope(self):
        program = {
            "handle": "wickr",
            "request_user_agent": "wickrvrpresearcher_iNeed2p",
            "_scope": [
                {"id": "admin", "attributes": {"asset_type": "DOMAIN", "asset_identifier": "admin.wickr.com", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": ""}},
                {"id": "www", "attributes": {"asset_type": "DOMAIN", "asset_identifier": "www.wickr.com", "eligible_for_submission": True, "eligible_for_bounty": False, "instruction": ""}},
                {"id": "support", "attributes": {"asset_type": "DOMAIN", "asset_identifier": "support.wickr.com", "eligible_for_submission": False, "eligible_for_bounty": False, "instruction": ""}},
            ],
        }
        with patch("hunter350.program_library.load_programs", return_value=[program]):
            self.assertEqual(user_agent_for_url("https://admin.wickr.com/", "fallback"), "wickrvrpresearcher_iNeed2p")
            self.assertEqual(user_agent_for_url("https://www.wickr.com/", "fallback"), "wickrvrpresearcher_iNeed2p")
            self.assertEqual(user_agent_for_url("https://support.wickr.com/", "fallback"), "fallback")
            self.assertEqual(user_agent_for_url("https://evil-wickr.com/", "fallback"), "fallback")


if __name__ == "__main__":
    unittest.main()
