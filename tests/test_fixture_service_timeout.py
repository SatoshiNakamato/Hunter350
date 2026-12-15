"""Fixture HTTP handler bounds a slow client's request read."""
import os
import socket
import unittest
from unittest.mock import patch

from fixture_service.server import FixtureHandler, main


class _Server:
    pass


class FixtureServiceTimeoutTests(unittest.TestCase):
    def test_handler_sets_bounded_socket_timeout(self):
        server_side, client_side = socket.socketpair()
        try:
            client_side.sendall(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
            FixtureHandler(server_side, ("127.0.0.1", 12345), _Server())
            self.assertEqual(server_side.gettimeout(), 10)
            response = client_side.recv(4096)
            self.assertIn(b"200 OK", response)
        finally:
            server_side.close()
            client_side.close()


    def test_fixture_service_rejects_non_loopback_bind_host(self):
        with patch.dict(os.environ, {"PORT": "8080", "HUNTER350_FIXTURE_BIND_HOST": "0.0.0.0"}, clear=True), \
             patch("fixture_service.server.FixtureHTTPServer") as server:
            with self.assertRaises(SystemExit):
                main()
        server.assert_not_called()

    def test_fixture_service_defaults_to_loopback_bind_host(self):
        with patch.dict(os.environ, {"PORT": "8080"}, clear=True), \
             patch("fixture_service.server.FixtureHTTPServer") as server:
            main()
        server.assert_called_once()
        self.assertEqual(server.call_args.args[0], ("127.0.0.1", 8080))

if __name__ == "__main__":
    unittest.main()
