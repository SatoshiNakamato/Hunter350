"""Public-HTTPS-only, DNS-pinned transport for all worker HTTP requests.

The worker must not resolve an authorized hostname once for a safety check and
then let urllib resolve it again at connect time. This module pins the socket to
one address from a DNS answer set that is entirely globally routable, while TLS
SNI and certificate validation continue to use the original hostname.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener


def resolve_public_https_target(url: str) -> tuple[str, str, int]:
    """Return (hostname, pinned_ip, port), rejecting private or mixed DNS."""
    try:
        parsed = urlsplit(str(url or ""))
        if (parsed.scheme.lower() != "https" or not parsed.hostname
                or parsed.username or parsed.password
                or parsed.port not in (None, 443)):
            raise ValueError("HTTPS URL with default port and no credentials required")
        host = parsed.hostname.rstrip(".").lower()
        rows = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
        addresses = sorted({
            row[4][0].split("%", 1)[0]
            for row in rows
        })
        if not addresses:
            raise ValueError("hostname did not resolve")
        parsed_addresses = [ipaddress.ip_address(value) for value in addresses]
        if not all(address.is_global for address in parsed_addresses):
            raise ValueError("hostname resolves to a non-public or mixed address set")
        return host, addresses[0], 443
    except (OSError, ValueError, TypeError) as exc:
        raise URLError("Blocked unsafe or unresolved HTTPS destination") from exc


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, *, pinned_ip: str, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(host, **kwargs)

    def connect(self):
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self, host: str, pinned_ip: str):
        super().__init__()
        self._pinned_host = host
        self._pinned_ip = pinned_ip

    def https_open(self, request):
        parsed = urlsplit(request.full_url)
        if ((parsed.hostname or "").rstrip(".").lower() != self._pinned_host
                or parsed.scheme.lower() != "https"
                or parsed.port not in (None, 443)):
            raise URLError("Pinned HTTPS handler cannot be reused for another host or port")
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(
                host, pinned_ip=self._pinned_ip, **kwargs
            ),
            request,
            context=self._context,
            check_hostname=self._check_hostname,
        )


def safe_https_opener(url: str, *handlers):
    """Build a no-proxy, no-DNS-relookup HTTPS opener for one public host."""
    host, pinned_ip, _port = resolve_public_https_target(url)
    return build_opener(
        ProxyHandler({}),
        _PinnedHTTPSHandler(host, pinned_ip),
        *handlers,
    )
