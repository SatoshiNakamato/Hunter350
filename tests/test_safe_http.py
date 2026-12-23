"""Tests for public-only DNS-pinned HTTPS transport."""
import socket
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError
from urllib.request import (
    FileHandler,
    FTPHandler,
    HTTPRedirectHandler,
    ProxyHandler,
    Request,
)

from hunter350.safe_http import (
    _PinnedHTTPSConnection,
    resolve_public_https_target,
    safe_https_opener,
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
        proxy = next(handler for handler in opener.handlers if isinstance(handler, ProxyHandler))
        self.assertEqual(proxy.proxies, {})
        self.assertTrue(any(isinstance(handler, HTTPRedirectHandler)
                            and type(handler).__name__ == "_NoRedirect"
                            for handler in opener.handlers))
        self.assertFalse(any(isinstance(handler, FTPHandler) for handler in opener.handlers))
        self.assertFalse(any(isinstance(handler, FileHandler) for handler in opener.handlers))
        self.assertFalse(any(type(handler).__name__ in {"DataHandler", "UnknownHandler"}
                             for handler in opener.handlers))

    def test_https_opener_rejects_http_scheme_handler(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            opener = safe_https_opener("https://target.example/path")
        blocked = next(handler for handler in opener.handlers
                       if type(handler).__name__ == "_BlockedHTTPHandler")
        with self.assertRaises(URLError):
            blocked.http_open(Request("http://169.254.169.254/latest/meta-data/"))

    def test_http_opener_rejects_https_scheme_handler(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34", 80),
        ):
            opener = safe_https_opener("http://target.example/path")
        blocked = next(handler for handler in opener.handlers
                       if type(handler).__name__ == "_BlockedHTTPSHandler")
        with self.assertRaises(URLError):
            blocked.https_open(Request("https://target.example/path"))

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


    def test_rejects_public_looking_transition_addresses_with_private_embedded_ipv4(self):
        from hunter350.safe_http import _is_public_ip

        for address in (
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::a9fe:a9fe",
            "::ffff:169.254.169.254",
            "2002:a9fe:a9fe::1",
        ):
            with self.subTest(address=address):
                self.assertFalse(_is_public_ip(address))

    def test_rejects_raw_control_whitespace_and_backslash_in_urls(self):
        for url in (
            "https://target.example/path\nhttps://evil.example/",
            "https://target.example/path\t",
            "https://target.example/path with-space",
            "https://target.example\\@evil.example/",
        ):
            with self.subTest(url=url), self.assertRaises(URLError):
                resolve_public_https_target(url)

    def test_custom_redirect_following_handler_is_rejected(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            with self.assertRaises(ValueError):
                safe_https_opener("https://target.example/path", HTTPRedirectHandler())

    def test_rejects_empty_userinfo_and_port_zero(self):
        for url in (
            "https://@target.example/",
            "https://target.example:0/",
            "http://@target.example/",
            "http://target.example:0/",
        ):
            with self.subTest(url=url), self.assertRaises(URLError):
                resolve_public_https_target(url)


if __name__ == "__main__":
    unittest.main()
