"""Public HTTP(S), DNS-pinned transport for all worker web requests.

The worker pins sockets to globally routable DNS answers, so urllib cannot
resolve an authorized hostname a second time at connection time. HTTPS keeps
normal certificate validation and hostname SNI; HTTP uses the same pinned IP.
"""
from __future__ import annotations

import errno
import http.client
import ipaddress
import re
import socket
import ssl
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import (
    HTTPDefaultErrorHandler,
    HTTPErrorProcessor,
    HTTPHandler,
    HTTPSHandler,
    OpenerDirector,
)

_SAFE_DNS_DIAGNOSTICS = {
    "Name or service not known", "Temporary failure in name resolution",
    "Non-recoverable failure in name resolution", "No address associated with hostname",
    "nodename nor servname provided, or not known", "getaddrinfo failed",
}


def _safe_dns_reason(exc: socket.gaierror) -> str | None:
    value = getattr(exc, "strerror", None)
    if not isinstance(value, str) and len(getattr(exc, "args", ())) == 1:
        value = str(exc)
    return value if value in _SAFE_DNS_DIAGNOSTICS else None


def transport_error_fields(exc: BaseException) -> dict[str, object]:
    """Classify transport errors without exposing URLs, headers, or exception text."""
    cause = exc.reason if isinstance(exc, URLError) else exc
    if isinstance(exc, HTTPError):
        category = "redirect" if 300 <= exc.code < 400 else "http_response"
        return {"error_class": category, "exception_type": type(exc).__name__, "http_status": exc.code}
    if isinstance(cause, socket.gaierror):
        error_class = "dns"
    elif isinstance(cause, ssl.SSLError):
        error_class = "tls"
    elif isinstance(cause, (TimeoutError, socket.timeout)):
        error_class = "timeout"
    elif isinstance(cause, (ConnectionError, OSError)):
        error_class = "connection"
    elif isinstance(cause, ValueError):
        error_class = "destination_validation"
    else:
        error_class = "other"
    fields: dict[str, object] = {
        "error_class": error_class,
        "exception_type": type(cause).__name__,
    }
    code = getattr(cause, "errno", None)
    if isinstance(code, int):
        fields["errno"] = code
    if isinstance(cause, socket.gaierror):
        fields["os_error"] = {
            getattr(socket, "EAI_AGAIN", object()): "dns_temporary_failure",
            getattr(socket, "EAI_NONAME", object()): "dns_name_not_found",
            getattr(socket, "EAI_FAIL", object()): "dns_server_failure",
        }.get(code, "dns_resolution_failure")
        reason = _safe_dns_reason(cause)
        if reason:
            fields["os_error_detail"] = reason
    elif isinstance(cause, ssl.SSLError):
        reason = getattr(cause, "reason", None)
        if isinstance(reason, str) and re.fullmatch(r"[A-Z0-9_]{1,64}", reason):
            fields["tls_reason"] = reason
    elif isinstance(cause, OSError):
        fields["os_error"] = {
            getattr(errno, name, object()): value
            for name, value in (
                ("ECONNREFUSED", "connection_refused"), ("ECONNRESET", "connection_reset"),
                ("ETIMEDOUT", "connection_timed_out"), ("ENETUNREACH", "network_unreachable"),
                ("EHOSTUNREACH", "host_unreachable"),
            )
        }.get(code, "socket_os_error")
    if isinstance(exc, HTTPError):
        fields["http_status"] = exc.code
    return fields


def _is_public_ip(value: str) -> bool:
    """Reject special-use and tunneled addresses even when platform flags say global."""
    try:
        address = ipaddress.ip_address(str(value).split("%", 1)[0])
    except ValueError:
        return False
    if not (address.is_global and not (
        address.is_reserved or address.is_multicast or address.is_unspecified
        or address.is_link_local or address.is_loopback or address.is_private
    )):
        return False
    if isinstance(address, ipaddress.IPv6Address):
        if address.ipv4_mapped is not None:
            return _is_public_ip(str(address.ipv4_mapped))
        if address.sixtofour is not None:
            return _is_public_ip(str(address.sixtofour))
        if address.teredo is not None:
            server, client = address.teredo
            return _is_public_ip(str(server)) and _is_public_ip(str(client))
        if address in ipaddress.ip_network("64:ff9b::/96"):
            return _is_public_ip(str(ipaddress.IPv4Address(int(address) & 0xffffffff)))
        if address in ipaddress.ip_network("64:ff9b:1::/48"):
            return False
    return True


def resolve_public_https_target(url: str) -> tuple[str, str, int]:
    """Return (hostname, pinned_ip, port), rejecting private or mixed DNS."""
    try:
        raw_url = str(url or "")
        if (not raw_url or "\\" in raw_url
                or any(ord(char) <= 32 or ord(char) == 127 for char in raw_url)):
            raise ValueError("HTTP(S) URL contains unsafe characters")
        parsed = urlsplit(raw_url)
        scheme = parsed.scheme.lower()
        if (scheme not in {"https", "http"} or not parsed.hostname
                or "@" in parsed.netloc):
            raise ValueError("HTTP(S) URL without credentials required")
        port = parsed.port if parsed.port is not None else (443 if scheme == "https" else 80)
        if port != (443 if scheme == "https" else 80):
            raise ValueError("Only default HTTP(S) ports are supported")
        host = parsed.hostname.rstrip(".").lower()
        rows = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        addresses = sorted(
            {row[4][0].split("%", 1)[0] for row in rows},
            key=lambda value: (ipaddress.ip_address(value).version, int(ipaddress.ip_address(value))),
        )
        if not addresses:
            raise ValueError("hostname did not resolve")
        if not all(_is_public_ip(value) for value in addresses):
            raise ValueError("hostname resolves to a non-public or mixed address set")
        return host, addresses[0], port
    except (OSError, ValueError, TypeError) as exc:
        # Log only stable error class/errno plus cycle correlation. The exception
        # text and destination are omitted because either can contain user data.
        from .log_context import emit
        emit("transport_failure", phase="dns_preflight", **transport_error_fields(exc))
        # Preserve a bounded low-level cause for callers that need diagnosis;
        # sanitized logs remain the only operator-facing detail by default.
        safe_reason = _safe_dns_reason(exc) if isinstance(exc, socket.gaierror) else None
        if not safe_reason:
            safe_reason = "unavailable"
        detail = f"{type(exc).__name__}: {getattr(exc, 'errno', '')}; {safe_reason}"[:140]
        raise URLError(f"Blocked unsafe or unresolved HTTP(S) destination ({detail})") from exc


class _DiagnosticOpenerDirector(OpenerDirector):
    def open(self, fullurl, data=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT):
        try:
            return super().open(fullurl, data=data, timeout=timeout)
        except (HTTPError, URLError, OSError, TimeoutError, ssl.SSLError) as exc:
            from .log_context import emit
            emit("transport_failure", phase="http_request", **transport_error_fields(exc))
            raise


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
        except Exception:
            self.sock = None
            sock.close()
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
        except Exception:
            self.sock = None
            sock.close()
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
    """Build a no-proxy, DNS-pinned HTTP(S) opener for one public host."""
    host, pinned_ip, port = resolve_public_https_target(url)
    parsed = urlsplit(url)
    pinned_handler = (
        _PinnedHTTPSHandler(host, pinned_ip)
        if parsed.scheme.lower() == "https"
        else _PinnedHTTPHandler(host, pinned_ip, port)
    )
    # Do not use build_opener(): its defaults include general HTTP and redirect
    # handlers plus FTP/file/data handlers. A redirect could otherwise escape
    # the one-host DNS pin. Register only the handlers needed for urllib's
    # response/error processing and this pinned scheme.
    opener = _DiagnosticOpenerDirector()
    for handler in (
        HTTPDefaultErrorHandler(),
        HTTPErrorProcessor(),
        pinned_handler,
        *handlers,
    ):
        opener.add_handler(handler)
    return opener


def user_agent_for_url(url: str, fallback: str) -> str:
    """Select the configured program User-Agent only for an exact eligible scope match."""
    try:
        from .program_library import ProgramLibraryError, load_programs
        from .scope import scope_asset_from_api, url_is_in_scope
        for program in load_programs():
            value = str(program.get("request_user_agent") or "").strip()
            if not value:
                continue
            for raw in program.get("_scope", []):
                asset = scope_asset_from_api(raw, str(program.get("handle") or ""))
                if asset and asset.eligible_for_submission and url_is_in_scope(str(url), asset):
                    return value
    except ProgramLibraryError:
        # Invalid manual policy/scope or missing required User-Agent must stop target requests.
        raise
    except (OSError, ValueError, TypeError, KeyError):
        # Other identity lookup failures use the neutral default; scope authorization remains independent.
        pass
    return fallback
