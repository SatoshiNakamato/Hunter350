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


def _is_public_ip(value: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Reject non-public addresses, including public-looking transition/NAT64 forms."""
    try:
        address = value if isinstance(value, (ipaddress.IPv4Address, ipaddress.IPv6Address)) else ipaddress.ip_address(str(value).split("%", 1)[0])
    except (TypeError, ValueError):
        return False

    embedded: list[ipaddress.IPv4Address] = []
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            embedded.append(address.ipv4_mapped)
        if address.sixtofour is not None:
            embedded.append(address.sixtofour)
        if address.teredo is not None:
            embedded.extend(address.teredo)
        if address in ipaddress.ip_network("64:ff9b::/96"):
            embedded.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))
        if address in ipaddress.ip_network("64:ff9b:1::/48"):
            embedded.append(ipaddress.IPv4Address(int(address) & 0xFFFFFFFF))

    if any(
        not item.is_global or item.is_private or item.is_reserved
        or item.is_loopback or item.is_link_local or item.is_multicast
        or item.is_unspecified
        for item in embedded
    ):
        return False
    return (
        address.is_global
        and not address.is_private
        and not address.is_reserved
        and not address.is_loopback
        and not address.is_link_local
        and not address.is_multicast
        and not address.is_unspecified
    )


def resolve_public_https_target(url: str) -> tuple[str, str, int]:
    """Return (hostname, pinned_ip, port), rejecting private or mixed DNS."""
    try:
        raw_url = str(url or "")
        if any(ord(char) < 32 or ord(char) == 127 or char.isspace() or char == "\\" for char in raw_url):
            raise ValueError("URL contains raw control, whitespace, or backslash characters")
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if (scheme not in {"https", "http"} or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or "@" in parsed.netloc):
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
        if not all(_is_public_ip(address) for address in parsed_addresses):
            raise ValueError("hostname resolves to a non-public, reserved, or mixed address set")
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


class _ExplicitNoProxyHandler(ProxyHandler):
    """Register an explicit empty proxy policy without consulting environment vars."""

    handler_order = 100

    def __init__(self):
        super().__init__({})

    def http_open(self, request):
        return None

    def https_open(self, request):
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
        try:
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
                sock = self.sock
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            try:
                sock.close()
            except OSError:
                pass
            self.sock = None
            raise


class _PinnedHTTPConnection(http.client.HTTPConnection):
    def __init__(self, host: str, *, pinned_ip: str, **kwargs):
        self._pinned_ip = pinned_ip
        super().__init__(host, **kwargs)

    def connect(self):
        sock = socket.create_connection(
            (self._pinned_ip, self.port), self.timeout, self.source_address
        )
        try:
            if self._tunnel_host:
                self.sock = sock
                self._tunnel()
                sock = self.sock
            self.sock = sock
        except BaseException:
            try:
                sock.close()
            except OSError:
                pass
            self.sock = None
            raise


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
                or (parsed.port if parsed.port is not None else 80) != self._pinned_port):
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
                or (parsed.port if parsed.port is not None else 443) != 443):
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
    opener.add_handler(_ExplicitNoProxyHandler())
    opener.add_handler(HTTPDefaultErrorHandler())
    opener.add_handler(HTTPErrorProcessor())
    if parsed.scheme.lower() == "https":
        opener.add_handler(_PinnedHTTPSHandler(host, pinned_ip))
        opener.add_handler(_BlockedHTTPHandler())
    else:
        opener.add_handler(_PinnedHTTPHandler(host, pinned_ip, port))
        opener.add_handler(_BlockedHTTPSHandler())
    supplied = tuple(handlers)
    if any(
        isinstance(handler, HTTPRedirectHandler) and not isinstance(handler, _NoRedirect)
        for handler in supplied
    ):
        raise ValueError("Redirect-following handlers are not permitted.")
    if not any(isinstance(handler, _NoRedirect) for handler in supplied):
        supplied = (_NoRedirect(), *supplied)
    for handler in supplied:
        opener.add_handler(handler)
    return opener
