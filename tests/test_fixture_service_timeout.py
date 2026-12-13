"""Fixture HTTP handler bounds a slow client's request read."""
import socket
import unittest

from fixture_service.server import FixtureHandler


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


if __name__ == "__main__":
    unittest.main()
