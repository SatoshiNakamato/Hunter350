"""Public-address-only HTTPS transport with DNS-pinned connections.

All target and researcher-owned fixture requests use this opener. It rejects
private, loopback, link-local, reserved, and mixed public/private DNS answers,
then connects to one validated IP while preserving the original Host header and
TLS SNI/certificate hostname. Environment HTTP proxies are deliberately disabled.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import HTTPSHandler, ProxyHandler, build_opener


class UnsafeNetworkTarget(URLError):
    """Raised when a target cannot be proven to resolve only to public addresses."""


def resolve_public_addresses(host: str, port: int = 443) -> list[str]:
    name = str(host or "").strip().rstrip(".")
    if not name or not 1 <= int(port) <= 65535:
        raise UnsafeNetworkTarget("Target hostname or port is invalid.")
    try:
        literal = ipaddress.ip_address(name.split("%", 1)[0])
    except ValueError:
        literal = None
    if literal is not None:
        if not literal.is_global:
            raise UnsafeNetworkTarget("Private or non-public network destinations are blocked.")
        return [str(literal)]
    try:
        rows = socket.getaddrinfo(name, int(port), type=socket.SOCK_STREAM)
        addresses = sorted({
            str(row[4][0]).split("%", 1)[0]
            for row in rows
        })
        parsed = [ipaddress.ip_address(value) for value in addresses]
    except (OSError, TypeError, ValueError) as exc:
        raise UnsafeNetworkTarget("Target hostname did not resolve to valid public addresses.") from exc
    if not parsed or any(not address.is_global for address in parsed):
        raise UnsafeNetworkTarget("Private, reserved, or mixed public/private DNS destinations are blocked.")
    return [str(address) for address in parsed]


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    def __init__(self, host: str, *, pinned_ip: str, **kwargs):
        super().__init__(host, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        raw_socket = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        try:
            # Use the original hostname for SNI and certificate verification,
            # while the TCP connection is pinned to the validated public IP.
            self.sock = self._context.wrap_socket(
                raw_socket, server_hostname=self.host
            )
        except Exception:
            raw_socket.close()
            raise


class PublicOnlyHTTPSHandler(HTTPSHandler):
    def https_open(self, request):
        parsed = urlsplit(request.full_url)
        if parsed.scheme.lower() != "https" or not parsed.hostname:
            raise UnsafeNetworkTarget("Only HTTPS targets are supported.")
        port = parsed.port or 443
        addresses = resolve_public_addresses(parsed.hostname, port)
        pinned_ip = addresses[0]
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(
                host, pinned_ip=pinned_ip, **kwargs
            ),
            request,
            context=self._context,
            check_hostname=self._check_hostname,
        )


def build_public_opener(*handlers):
    """Build a no-proxy opener that validates and pins every HTTPS connection."""
    return build_opener(ProxyHandler({}), PublicOnlyHTTPSHandler(), *handlers)
