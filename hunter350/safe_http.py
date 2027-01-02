"""Public HTTP(S), DNS-pinned transport for all worker web requests.

The worker pins sockets to globally routable DNS answers, so urllib cannot
resolve an authorized hostname a second time at connection time. HTTPS keeps
normal certificate validation and hostname SNI; HTTP uses the same pinned IP.
"""
from __future__ import annotations

import errno
import http.client
import ipaddress
import os
import re
import socket
import ssl
import subprocess
import threading
import time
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


def _effective_transport_cause(exc: BaseException) -> BaseException:
    """Return the exception instance that carries the failure category.

    ``resolve_public_https_target`` wraps the original failure in a
    ``URLError`` with a bounded string reason (``from exc`` chaining keeps
    the cause). Classifying the wrapper's string reason would collapse
    every DNS/validation failure to ``other``/``str``, so walk the cause
    chain (then the ``URLError.reason`` payload) to the first real
    exception instance.
    """
    seen: set[int] = set()
    current: BaseException | None = exc
    while current is not None and id(current) not in seen:
        seen.add(id(current))
        if isinstance(current, HTTPError):
            return current
        if isinstance(current, URLError):
            chained = current.__cause__ or current.__context__
            if chained is not None and id(chained) not in seen:
                current = chained
                continue
            reason = current.reason
            if isinstance(reason, BaseException) and not isinstance(reason, URLError):
                return reason
            return current
        return current
    return exc


def transport_error_fields(exc: BaseException) -> dict[str, object]:
    """Classify transport errors without exposing URLs, headers, or exception text."""
    cause = _effective_transport_cause(exc)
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
    elif isinstance(cause, http.client.HTTPException):
        error_class = "http_protocol"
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
        if isinstance(cause, ssl.SSLCertVerificationError):
            fields["os_error"] = "certificate_verification_failed"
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


_URL_TEXT_RE = re.compile(r"https?://[^\s\"'<>]+")
_BEARER_TEXT_RE = re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]+")
_TOKEN_SHAPE_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AIza[0-9A-Za-z_-]{20,}"
    r"|(?:sk|pk|rk|whsec)_(?:live|test)_[A-Za-z0-9]{8,})\b"
)
_SECRET_ENV_NAME_RE = re.compile(
    r"(?:KEY|TOKEN|PASSWORD|SECRET|CREDENTIAL)$", re.IGNORECASE
)


def configured_secret_values() -> tuple[str, ...]:
    """Harvest configured credential values from the environment.

    Mirrors the provider-redaction harvest used for AI diagnostics, but
    lives here so failure diagnostics can be stripped of exact configured
    secrets (including nonstandard formats such as custom endpoint keys)
    without depending on the AI provider module. Values are stripped and
    must be at least six characters to avoid redacting benign short text.
    """
    values = set()
    for name, value in os.environ.items():
        if _SECRET_ENV_NAME_RE.search(name):
            stripped = value.strip()
            if len(stripped) >= 6:
                values.add(stripped)
    return tuple(sorted(values, key=len, reverse=True))


def redact_configured_secrets(text: str) -> str:
    """Remove every configured credential value from ``text`` (exact match)."""
    for secret in configured_secret_values():
        text = text.replace(secret, "[REDACTED]")
    return text


def redact_failure_secrets(text: str) -> str:
    """Remove credentials from failure text: exact configured secrets first
    (covering nonstandard formats), then bearer/API-token shapes."""
    text = redact_configured_secrets(text)
    text = _BEARER_TEXT_RE.sub(r"\1[REDACTED]", text)
    text = _TOKEN_SHAPE_RE.sub("[REDACTED_TOKEN]", text)
    return text


def sanitize_failure_detail(value: object, *, limit: int = 180) -> str:
    """Bound exception text for persistence: no URLs, tokens, or raw secrets.

    Exact configured credentials and credential shapes are removed;
    hostnames and other request-sensitive text are removed by stripping
    URLs.
    """
    text = _URL_TEXT_RE.sub("<url>", str(value or ""))
    text = redact_failure_secrets(text)
    return " ".join(text.replace("\r", " ").replace("\n", " ").split())[:limit]


def _diagnostic_detail_for(cause: BaseException, fields: dict[str, object]) -> str:
    """Derive a safe one-line detail from the effective cause's stable fields."""
    error_class = fields.get("error_class")
    if error_class == "dns":
        return str(fields.get("os_error_detail") or fields.get("os_error") or "dns_resolution_failure")
    if error_class == "tls":
        parts = [str(fields.get("os_error") or "tls_failure")]
        if fields.get("tls_reason"):
            parts.append(str(fields["tls_reason"]))
        return " ".join(parts)
    if isinstance(cause, OSError) and fields.get("os_error"):
        return str(fields["os_error"])
    if error_class == "timeout":
        return "timeout"
    return ""


def failure_diagnostic_fields(exc: BaseException) -> dict[str, object]:
    """Return bounded, sanitized diagnostic fields for any failure boundary.

    Transport failures reuse :func:`transport_error_fields`; subprocess
    launch/timeout/exit failures and generic exceptions keep their type,
    return code, and a sanitized bounded detail. URLs, hostnames embedded
    in TLS/DNS errors, bearer tokens, and API-token shapes never survive.
    """
    cause = _effective_transport_cause(exc)
    fields = transport_error_fields(exc)
    detail = _diagnostic_detail_for(cause, fields)
    if isinstance(exc, HTTPError) or isinstance(cause, HTTPError):
        error = exc if isinstance(exc, HTTPError) else cause
        reason = sanitize_failure_detail(getattr(error, "reason", ""), limit=120)
        detail = f"HTTP {error.code} {reason}".strip()
    elif isinstance(cause, subprocess.TimeoutExpired):
        fields["error_class"] = "subprocess_timeout"
        cmd = getattr(cause, "cmd", "")
        program = ""
        if isinstance(cmd, (list, tuple)) and cmd:
            program = str(cmd[0]).rsplit("/", 1)[-1][:80]
        elif isinstance(cmd, str) and cmd:
            program = cmd.split()[0].rsplit("/", 1)[-1][:80]
        timeout_value = getattr(cause, "timeout", None)
        detail = f"subprocess timeout after {timeout_value}s{(' (' + program + ')') if program else ''}"
    elif isinstance(cause, subprocess.CalledProcessError):
        fields["error_class"] = "subprocess_exit"
        fields["returncode"] = cause.returncode
        stderr_tail = sanitize_failure_detail(
            getattr(cause, "stderr", "") or getattr(cause, "output", ""), limit=140
        )
        detail = f"exit={cause.returncode}" + (f"; {stderr_tail}" if stderr_tail else "")
    else:
        # Wrapper-level subprocess kinds (e.g. upstream_tools.UpstreamToolError)
        # carry an explicit machine-readable kind on the exception itself.
        kind = str(getattr(exc, "kind", "") or "").strip()
        kind_map = {
            "launch": "subprocess_launch", "timeout": "subprocess_timeout",
            "exit": "subprocess_exit", "output_limit": "subprocess_output_limit",
        }
        if kind in kind_map:
            fields["error_class"] = kind_map[kind]
            returncode = getattr(exc, "returncode", None)
            if isinstance(returncode, int):
                fields["returncode"] = returncode
            detail = sanitize_failure_detail(exc, limit=180)
        elif (
            fields.get("error_class") == "other"
            and isinstance(cause, OSError)
            and getattr(cause, "errno", None) in {
                errno.EACCES, errno.ENOENT, errno.E2BIG, errno.ELIBBAD, errno.ENOMEM,
            }
            and not isinstance(cause, (ConnectionError, TimeoutError))
        ):
            # Plausible subprocess launch failure surfaced as a bare OSError.
            fields["error_class"] = "subprocess_launch"
            detail = sanitize_failure_detail(
                getattr(cause, "strerror", "") or type(cause).__name__, limit=120
            )
    if not detail and fields.get("error_class") not in {"dns", "tls", "timeout", "connection"}:
        # Generic boundary: keep the message useful but bounded/sanitized.
        # Skip wrapper string reasons that merely restate the type.
        raw = cause.reason if isinstance(cause, URLError) and isinstance(cause.reason, str) else cause
        if not (isinstance(cause, URLError) and isinstance(cause.reason, str) and "Blocked unsafe" in cause.reason):
            detail = sanitize_failure_detail(raw, limit=180)
    fields["detail"] = detail[:200]
    if type(exc).__name__ != fields.get("exception_type"):
        fields["cause_type"] = fields["exception_type"]
        fields["exception_type"] = type(exc).__name__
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


_HOST_SAFE_RE = re.compile(r"^[a-z0-9._-]{1,253}$")
_SEGMENT_SAFE_RE = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def _sanitized_endpoint_fields(raw_url) -> dict[str, object]:
    """Endpoint diagnostics that can never leak request secrets.

    Emits only the hostname (never userinfo/port), the first path
    segment when it is a plain safe token, and a capped path depth.
    Query strings, fragments, credentials, and deeper path segments
    (which can carry tokens) are never included.
    """
    fields: dict[str, object] = {}
    try:
        url = getattr(raw_url, "full_url", raw_url)
        parsed = urlsplit(str(url))
        host = (parsed.hostname or "").lower()
        if _HOST_SAFE_RE.fullmatch(host):
            fields["host"] = host
        segments = [segment for segment in parsed.path.split("/") if segment]
        fields["path_depth"] = min(len(segments), 9)
        if not segments:
            fields["path_class"] = "root"
        elif _SEGMENT_SAFE_RE.fullmatch(segments[0]):
            fields["path_class"] = segments[0]
        else:
            fields["path_class"] = "other"
    except Exception:  # noqa: BLE001 - diagnostics must never break transport
        return {}
    return fields


_HTTP_DIAG_WINDOW_SECONDS = 60.0
_HTTP_DIAG_MAX_KEYS = 256
# Keys beyond the full-key cap aggregate into coarse overflow buckets
# keyed by (event, phase, status, exception) — never by host/path, so
# bucket cardinality stays tiny. Beyond the coarse-bucket cap, one
# catch-all bucket per (event, phase) absorbs any further cardinality:
# event and phase are internal constants in production (two events,
# a handful of operation labels), so catch-all entries stay tiny too,
# and a catch-all summary is honestly unclassified (no borrowed
# status/exception from whichever call rolls the window). Total state
# is therefore hard-bounded no matter how many distinct endpoints the
# worker ever sees, and repeats of unseen keys can never degrade into
# one log line per request.
_HTTP_DIAG_MAX_OVERFLOW_KEYS = 16
# Event, phase, and method identities key aggregator state directly,
# and safe_https_opener accepts an arbitrary operation string, so
# unknown labels are normalized into one bounded "__other__" category
# via finite allow-lists. Catch-all buckets are keyed by
# (event, phase) only -- at most (known events + 1) x (known phases
# + 2: "__other__" and missing) -- and their summaries omit the
# method/status/exception classification entirely rather than
# borrowing the rolling call's. Total state therefore stays genuinely
# finite (<= 256 + 16 + 21 entries) no matter what labels callers pass.
_DIAG_KNOWN_EVENTS = frozenset({"http_error_response", "transport_failure"})
_DIAG_KNOWN_PHASES = frozenset({
    "http_request", "discovery_cors", "discovery_observe",
    "fixture_fetch", "validation_fetch",
})
_DIAG_OTHER_LABEL = "__other__"
_HTTP_DIAG_LOCK = threading.Lock()
_HTTP_DIAG_STATE: dict[tuple, dict] = {}
_HTTP_DIAG_OVERFLOW: dict[tuple, dict] = {}


def _diag_event_key(event: object) -> str:
    return event if event in _DIAG_KNOWN_EVENTS else _DIAG_OTHER_LABEL


def _diag_phase_key(phase: object) -> str:
    label = str(phase or "")
    if label in _DIAG_KNOWN_PHASES:
        return label
    return _DIAG_OTHER_LABEL if label else ""


_DIAG_KNOWN_METHODS = frozenset({
    "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS",
})


def _diag_method_key(method: object) -> str:
    """Finite allow-list for HTTP methods: only the labels above are
    ever recorded; missing, unknown, custom, or non-string values map
    to the bounded "__other__" category and never reach a log line
    in raw form."""
    if not isinstance(method, str):
        return _DIAG_OTHER_LABEL
    label = method.upper()
    return label if label in _DIAG_KNOWN_METHODS else _DIAG_OTHER_LABEL


def _request_method_label(fullurl: object) -> str:
    """Extract the method from the actual request representation when
    it exposes get_method() (urllib Request, as production callers
    pass); other representations have no safely readable method and
    map to "__other__". Extraction must never break transport."""
    get_method = getattr(fullurl, "get_method", None)
    if callable(get_method):
        try:
            return _diag_method_key(get_method())
        except Exception:  # noqa: BLE001 - diagnostics must never break transport
            return _DIAG_OTHER_LABEL
    return _DIAG_OTHER_LABEL


def _reset_http_diagnostic_aggregator() -> None:
    with _HTTP_DIAG_LOCK:
        _HTTP_DIAG_STATE.clear()
        _HTTP_DIAG_OVERFLOW.clear()


def _diag_summary_fields(identity: dict, count: int) -> dict[str, object]:
    summary: dict[str, object] = {
        "phase": identity.get("phase"),
        "exception_type": identity.get("exception_type"),
        "count": count,
        "window_seconds": int(_HTTP_DIAG_WINDOW_SECONDS),
    }
    if identity.get("overflow"):
        summary["overflow"] = True
    else:
        summary["host"] = identity.get("host")
        summary["path_class"] = identity.get("path_class")
    if identity.get("method") is not None:
        summary["method"] = identity["method"]
    if identity.get("http_status") is not None:
        summary["http_status"] = identity["http_status"]
    elif identity.get("error_class") is not None:
        summary["error_class"] = identity["error_class"]
    return summary


def _diag_touch(entry: dict, identity: dict, fields: dict, current: float):
    """Advance one entry's window; return (summary_or_None, emit_now)."""
    if current - entry["window_start"] >= _HTTP_DIAG_WINDOW_SECONDS:
        summary = None
        if entry["count"] > 1:
            summary = _diag_summary_fields(identity, entry["count"])
        entry["window_start"] = current
        entry["count"] = 1
        return summary, True
    entry["count"] += 1
    return None, False


def _emit_http_diagnostic(event: str, fields: dict, *, now: float | None = None) -> None:
    """Emit one HTTP diagnostic, aggregating identical repeats over a window.

    The first occurrence in a 60-second window emits immediately;
    repeats only increment a counter; at rollover a ``<event>_summary``
    line carries the count. This keeps routine discovery 404/403s
    diagnosable (operation/host/path-class/status + volume) without a
    log line per request. Legacy event names and fields are preserved.
    """
    from .log_context import emit

    current = time.monotonic() if now is None else float(now)
    event_key = _diag_event_key(event)
    phase_key = _diag_phase_key(fields.get("phase"))
    identity_phase = phase_key or fields.get("phase")
    method_key = _diag_method_key(fields.get("method"))
    if "method" in fields:
        # Immediate lines carry only the normalized label, never a
        # caller-supplied raw method string (copy: never mutate the
        # caller's dict).
        fields = {**fields, "method": method_key}
    status_key = fields.get("http_status", fields.get("error_class", ""))
    key = (
        event_key,
        phase_key,
        method_key,
        str(fields.get("host") or ""),
        str(fields.get("path_class") or ""),
        str(status_key),
        str(fields.get("exception_type") or ""),
    )
    identity = {
        "phase": identity_phase,
        "method": method_key,
        "host": fields.get("host"),
        "path_class": fields.get("path_class"),
        "exception_type": fields.get("exception_type"),
    }
    if "http_status" in fields:
        identity["http_status"] = fields["http_status"]
    elif "error_class" in fields:
        identity["error_class"] = fields["error_class"]
    overflow_key = (
        event_key,
        phase_key,
        method_key,
        str(status_key),
        str(fields.get("exception_type") or ""),
    )
    summaries: list[tuple[str, dict[str, object]]] = []
    emit_now = True
    emitted_fields = fields
    with _HTTP_DIAG_LOCK:
        entry = _HTTP_DIAG_STATE.get(key)
        if entry is not None:
            summary, emit_now = _diag_touch(entry, identity, fields, current)
            if summary is not None:
                summaries.append((event_key, summary))
        else:
            if len(_HTTP_DIAG_STATE) >= _HTTP_DIAG_MAX_KEYS:
                # Reclaim expired full keys before resorting to overflow;
                # their counts are summarized, never silently dropped.
                for stale_key in [k for k, v in _HTTP_DIAG_STATE.items()
                                  if current - v["window_start"]
                                  >= _HTTP_DIAG_WINDOW_SECONDS]:
                    stale = _HTTP_DIAG_STATE.pop(stale_key)
                    if stale["count"] > 1:
                        summaries.append((stale_key[0], _diag_summary_fields(
                            stale["identity"], stale["count"])))
            if len(_HTTP_DIAG_STATE) < _HTTP_DIAG_MAX_KEYS:
                _HTTP_DIAG_STATE[key] = {
                    "window_start": current, "count": 1, "identity": identity}
            else:
                bucket = _HTTP_DIAG_OVERFLOW.get(overflow_key)
                bucket_identity = {**identity, "host": None,
                                   "path_class": None, "overflow": True}
                if bucket is None and len(_HTTP_DIAG_OVERFLOW) >= _HTTP_DIAG_MAX_OVERFLOW_KEYS:
                    # Last resort: key by (event, phase) only, so
                    # unrelated event identities never merge into one
                    # counter; the summary identity drops the
                    # status/exception classification entirely rather
                    # than borrowing the rolling call's.
                    overflow_key = (event_key, phase_key)
                    bucket_identity = {
                        "phase": identity_phase,
                        "exception_type": None, "host": None,
                        "path_class": None, "overflow": True}
                    bucket = _HTTP_DIAG_OVERFLOW.get(overflow_key)
                if bucket is None:
                    _HTTP_DIAG_OVERFLOW[overflow_key] = {
                        "window_start": current, "count": 1,
                        "identity": bucket_identity}
                    emitted_fields = {**fields, "overflow": True}
                else:
                    summary, emit_now = _diag_touch(
                        bucket, bucket_identity, fields, current)
                    if summary is not None:
                        summaries.append((event_key, summary))
                    if emit_now:
                        emitted_fields = {**fields, "overflow": True}
    for summary_event, pending in summaries:
        emit(summary_event + "_summary", **pending)
    if emit_now:
        emit(event, **emitted_fields)


class _DiagnosticOpenerDirector(OpenerDirector):
    def __init__(self, *, emit_http_errors: bool = True,
                 operation: str = "http_request"):
        super().__init__()
        self._emit_http_errors = emit_http_errors
        # Unknown operation labels map to the bounded "__other__"
        # category (see _diag_phase_key); missing/invalid labels keep
        # the historical default.
        self._operation = _diag_phase_key(operation) or "http_request"

    def open(self, fullurl, data=None, timeout=socket._GLOBAL_DEFAULT_TIMEOUT):
        try:
            return super().open(fullurl, data=data, timeout=timeout)
        except HTTPError as exc:
            # An HTTP response is not a transport failure: it is emitted
            # under its own event name (error_class still distinguishes
            # http_response/redirect) so routine 404/403 responses do not
            # masquerade as transport failures in operator logs. Callers
            # that convert HTTPError into a normal return value (the
            # encrypted state repository, where 404 is the missing-object
            # sentinel) opt out of the diagnostic entirely.
            if self._emit_http_errors:
                _emit_http_diagnostic(
                    "http_error_response",
                    {"phase": self._operation,
                     "method": _request_method_label(fullurl),
                     **transport_error_fields(exc),
                     **_sanitized_endpoint_fields(fullurl)},
                )
            raise
        except (URLError, OSError, TimeoutError, ssl.SSLError) as exc:
            _emit_http_diagnostic(
                "transport_failure",
                {"phase": self._operation,
                 "method": _request_method_label(fullurl),
                 **transport_error_fields(exc),
                 **_sanitized_endpoint_fields(fullurl)},
            )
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


def safe_https_opener(url: str, *handlers, emit_http_errors: bool = True,
                      operation: str = "http_request"):
    """Build a no-proxy, DNS-pinned HTTP(S) opener for one public host.

    ``emit_http_errors=False`` suppresses transport_failure logs for HTTP
    responses only (genuine DNS/TLS/connection failures still emit); use it
    only where the caller handles every HTTP status as a normal result.
    """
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
    opener = _DiagnosticOpenerDirector(emit_http_errors=emit_http_errors,
                                       operation=operation)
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
