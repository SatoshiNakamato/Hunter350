"""Public HTTP(S), DNS-pinned transport for all worker web requests.

The worker pins sockets to globally routable DNS answers, so urllib cannot
resolve an authorized hostname a second time at connection time. HTTPS keeps
normal certificate validation and hostname SNI; HTTP uses the same pinned IP.
"""
from __future__ import annotations

import http.client
import ipaddress
import socket
from urllib.error import URLError
from urllib.parse import urlsplit
from urllib.request import (
    BaseHandler,
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPHandler,
    HTTPRedirectHandler,
    HTTPSHandler,
    OpenerDirector,
    ProxyHandler,
)


def resolve_public_https_target(url: str) -> tuple[str, str, int]:
    """Return (hostname, pinned_ip, port), rejecting private or mixed DNS."""
    try:
        parsed = urlsplit(str(url or ""))
        scheme = parsed.scheme.lower()
        if (scheme not in {"https", "http"} or not parsed.hostname
                or parsed.username or parsed.password):
            raise ValueError("HTTP(S) URL without credentials required")
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if port == 0:
            raise ValueError("Port zero is not allowed")
        if port != (443 if scheme == "https" else 80):
            raise ValueError("Only default HTTP(S) ports are supported")
        host = parsed.hostname.rstrip(".").lower()
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(row[4][0].split("%", 1)[0] for row in rows))
        if not addresses:
            raise ValueError("hostname did not resolve")
        parsed_addresses = [ipaddress.ip_address(value) for value in addresses]
        nat64 = ipaddress.ip_network("64:ff9b::/96")
        for address in parsed_addresses:
            if isinstance(address, ipaddress.IPv6Address) and address in nat64:
                embedded = ipaddress.IPv4Address(int(address) & 0xFFFFFFFF)
                if not embedded.is_global:
                    raise ValueError("NAT64 address embeds a non-public IPv4 destination")
        if not all(address.is_global for address in parsed_addresses):
            raise ValueError("hostname resolves to a non-public or mixed address set")
        ordered = sorted(parsed_addresses, key=lambda item: (item.version != 4, str(item)))
        return host, str(ordered[0]), port
    except (OSError, ValueError, TypeError) as exc:
        # Preserve the safe, non-secret resolver/validation reason. Provider
        # callers use this to distinguish a local preflight block (no HTTP
        # request was sent) from an HTTP response returned by the provider.
        detail = f"{type(exc).__name__}: {exc!s}"[:180]
        raise URLError(f"Blocked unsafe or unresolved HTTP(S) destination ({detail})") from exc


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _BlockedHTTPHandler(BaseHandler):
    handler_order = 100

    def http_open(self, request):
        raise URLError("HTTP is not permitted by this HTTPS-only opener")


class _BlockedHTTPSHandler(BaseHandler):
    handler_order = 100

    def https_open(self, request):
        raise URLError("HTTPS is not permitted by this HTTP-only opener")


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


class _PinnedHTTPConnection(http.client.HTTPConnection):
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
        self.sock = sock


class _PinnedHTTPHandler(HTTPHandler):
    def __init__(self, host: str, pinned_ip: str, port: int):
        super().__init__()
        self._pinned_host = host
        self._pinned_ip = pinned_ip
        self._pinned_port = port

    def http_open(self, request):
        parsed = urlsplit(request.full_url)
        if ((parsed.hostname or "").rstrip(".").lower() != self._pinned_host
                or parsed.scheme.lower() != "http"
                or (parsed.port or 80) != self._pinned_port):
            raise URLError("Pinned HTTP handler cannot be reused for another host or port")
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPConnection(
                host, pinned_ip=self._pinned_ip, **kwargs
            ),
            request,
        )


class _PinnedHTTPSHandler(HTTPSHandler):
    def __init__(self, host: str, pinned_ip: str):
        super().__init__()
        # Some urllib releases set a private ``_check_hostname`` attribute and
        # forward it to ``do_open``. This handler always passes one explicit
        # ``self._context`` (certificate and hostname verification on) and never
        # the legacy flag, so drop the attribute entirely for identical behavior
        # across Python versions.
        self.__dict__.pop("_check_hostname", None)
        self._pinned_host = host
        self._pinned_ip = pinned_ip

    def https_open(self, request):
        parsed = urlsplit(request.full_url)
        if ((parsed.hostname or "").rstrip(".").lower() != self._pinned_host
                or parsed.scheme.lower() != "https"
                or (parsed.port or 443) != 443):
            raise URLError("Pinned HTTPS handler cannot be reused for another host or port")
        return self.do_open(
            lambda host, **kwargs: _PinnedHTTPSConnection(
                host, pinned_ip=self._pinned_ip, **kwargs
            ),
            request,
            context=self._context,
        )


def safe_https_opener(url: str, *handlers):
    """Build an explicit, no-proxy, DNS-pinned opener for exactly one public host.

    OpenerDirector is used instead of build_opener so urllib cannot silently
    register FTP, file, data, unknown-scheme, or unpinned HTTP(S) handlers.
    """
    host, pinned_ip, port = resolve_public_https_target(url)
    parsed = urlsplit(url)
    opener = OpenerDirector()
    opener.add_handler(ProxyHandler({}))
    opener.add_handler(HTTPDefaultErrorHandler())
    opener.add_handler(HTTPErrorProcessor())
    if parsed.scheme.lower() == "https":
        opener.add_handler(_PinnedHTTPSHandler(host, pinned_ip))
        opener.add_handler(_BlockedHTTPHandler())
    else:
        opener.add_handler(_PinnedHTTPHandler(host, pinned_ip, port))
        opener.add_handler(_BlockedHTTPSHandler())
    supplied = tuple(handlers)
    if not any(isinstance(handler, HTTPRedirectHandler) for handler in supplied):
        supplied = (_NoRedirect(), *supplied)
    for handler in supplied:
        opener.add_handler(handler)
    return opener
