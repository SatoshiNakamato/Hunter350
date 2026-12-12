"""Tests for public-only DNS-pinned HTTPS transport."""
import socket
import unittest
from urllib.error import URLError
from unittest.mock import patch

from hunter350.safe_http import resolve_public_https_target, safe_https_opener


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


if __name__ == "__main__":
    unittest.main()
