"""Tests for public-only DNS-pinned HTTPS transport."""
import socket
import unittest
from urllib.error import URLError
from unittest.mock import patch

from hunter350.safe_http import (\n    _PinnedHTTPSConnection, resolve_public_https_target, safe_https_opener,\n)


def _answer(ip):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 443))]


class SafeHttpTests(unittest.TestCase):
    def test_rejects_private_and_reserved_addresses(self):
        for address in ("127.0.0.1", "10.0.0.8", "169.254.169.254", "192.168.1.2"):
            with self.subTest(address=address), patch(
                "hunter350.safe_http.socket.getaddrinfo", return_value=_answer(address)
            ):
                with self.assertRaises(URLError):
                    resolve_public_https_target("https://target.example/")

    def test_rejects_mixed_public_and_private_dns_answers(self):
        answers = _answer("93.184.216.34") + _answer("10.0.0.4")
        with patch("hunter350.safe_http.socket.getaddrinfo", return_value=answers):
            with self.assertRaises(URLError):
                resolve_public_https_target("https://target.example/")

    def test_rejects_non_https_credentials_and_nonstandard_ports(self):
        for url in (
            "http://target.example/",
            "https://user:pass@target.example/",
            "https://target.example:8443/",
        ):
            with self.subTest(url=url):
                with self.assertRaises(URLError):
                    resolve_public_https_target(url)

    def test_opener_pins_the_public_address_and_disables_environment_proxies(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            opener = safe_https_opener("https://target.example/path")
        pinned = next(handler for handler in opener.handlers
                      if type(handler).__name__ == "_PinnedHTTPSHandler")
        proxy = next(handler for handler in opener.handlers
                     if type(handler).__name__ == "ProxyHandler")
        self.assertEqual(pinned._pinned_host, "target.example")
        self.assertEqual(pinned._pinned_ip, "93.184.216.34")
        self.assertEqual(proxy.proxies, {})

    def test_connection_uses_the_pinned_ip_without_resolving_hostname_again(self):
        context = unittest.mock.Mock()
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


if __name__ == "__main__":
    unittest.main()
