"""Canonical secret and credential redaction helpers for Hunter350.

Always redact full text BEFORE truncating excerpts so secrets straddling
boundary offsets cannot leak partial key material.
"""
from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit, urlunsplit

# Key names that typically carry credentials, tokens, cookies, or session IDs.
_SENSITIVE_KEY_RE = (
    r"(?:access[_-]?token|refresh[_-]?token|id[_-]?token|auth[_-]?token|"
    r"api[_-]?key|apikey|client[_-]?secret|private[_-]?key|password|passwd|"
    r"secret|authorization|proxy-authorization|cookie|set-cookie|x-api-key|"
    r"x-auth-token|session(?:[_-]?id)?|csrf(?:[_-]?token)?|xsrf(?:[_-]?token)?|"
    r"bearer|jwt|token|sig|signature|key|code|email)"
)

_PRIVATE_KEY_BLOCK_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----"
    r"[\s\S]*?"
    r"-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.IGNORECASE,
)

# JSON-quoted or single-quoted key/value assignments: "access_token": "abc"
_QUOTED_KV_RE = re.compile(
    rf"""(?i)(["'](?:[A-Za-z0-9_.-]*{_SENSITIVE_KEY_RE})["']\s*[:=]\s*)(["'])(?:\\.|(?!\2).)*\2"""
)

# Unquoted header/env/config assignments: Authorization: Bearer ..., API_KEY=...
# Also matches inline Authorization: Basic/Bearer ... and Cookie: ... anywhere in text.
_INLINE_HEADER_RE = re.compile(
    r"(?i)\b(proxy-authorization|authorization|set-cookie|cookie|x-api-key|x-auth-token)\s*:\s*"
    r"([^\r\n\"'<>]{1,2048})"
)

_ASSIGNMENT_RE = re.compile(
    r"(?im)(\b[A-Z0-9_]*(?:API[_-]?KEY|ACCESS[_-]?TOKEN|REFRESH[_-]?TOKEN|ID[_-]?TOKEN|"
    r"AUTH[_-]?TOKEN|TOKEN|SECRET|PASSWORD|PASSWD|CLIENT[_-]?SECRET|PRIVATE[_-]?KEY|"
    r"CREDENTIALS?)[A-Z0-9_]*\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;\"'&]+)"
)

_BEARER_BASIC_RE = re.compile(
    r"(?i)\b(Bearer|Basic|Digest)\s+([A-Za-z0-9._~+/=-]{4,})"
)

_JWT_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)

_KEY_PREFIX_RE = re.compile(
    r"\b(?:"
    r"(?:sk|rk)_live_[A-Za-z0-9]{8,}|"
    r"(?:sk|rk)_test_[A-Za-z0-9]{8,}|"
    r"sk-[A-Za-z0-9_-]{16,}|"
    r"gh[pousr]_[A-Za-z0-9]{20,}|"
    r"github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{10,}|"
    r"(?:AKIA|ASIA)[A-Z0-9]{16}|"
    r"AIza[0-9A-Za-z_-]{20,}|"
    r"glpat-[A-Za-z0-9_-]{20,}"
    r")\b"
)

# URL query/fragment parameter redaction requires a valid param identifier and '='.
_URL_PARAM_RE = re.compile(
    r"([?&#])([A-Za-z][A-Za-z0-9_.\-]{0,63})=([^&#\s\"'<>]*)"
)

_URL_IN_TEXT_RE = re.compile(r"https?://[^\s\"'<>]+")

_OPAQUE_TOKEN_RE = re.compile(r"\b[A-Za-z0-9+/=_-]{40,}\b")

# Identifiers that must survive cleaning when redact_opaque=True.
_SAFE_OPAQUE_RE = re.compile(
    r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|"
    r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}|"
    r"[a-z]+(?:[-_][a-z0-9]+)+)$"
)

_SENSITIVE_DICT_KEY_RE = re.compile(
    r"(?i)(?:^|[_-])(?:api[_-]?key|apikey|token|secret|password|passwd|"
    r"credential|authorization|cookie|set[_-]?cookie|x[_-]?api[_-]?key|"
    r"x[_-]?auth[_-]?token|private[_-]?key|client[_-]?secret|session[_-]?id|"
    r"csrf|xsrf|jwt|bearer)(?:$|[_-])"
)


def _strip_url_query_values(url: str) -> str:
    """Strip query/fragment values and userinfo from a URL without dropping path."""
    raw = str(url or "")
    try:
        parts = urlsplit(raw)
    except ValueError:
        return raw.split("?", 1)[0].split("#", 1)[0]
    if parts.scheme.lower() not in {"http", "https"}:
        return raw.split("?", 1)[0].split("#", 1)[0]
    netloc = parts.netloc
    if "@" in netloc:
        netloc = "[REDACTED]@" + netloc.rsplit("@", 1)[1]
    query = ""
    if parts.query:
        query_items = []
        for segment in parts.query.split("&"):
            if not segment:
                continue
            if "=" in segment:
                key = segment.split("=", 1)[0]
                if re.fullmatch(r"[A-Za-z][A-Za-z0-9_.\-]{0,63}", key):
                    query_items.append(f"{key}=[REDACTED]")
                else:
                    query_items.append("[REDACTED]")
            else:
                query_items.append("[REDACTED]")
        query = "&".join(query_items)
    fragment = "[REDACTED]" if parts.fragment else ""
    return urlunsplit((parts.scheme, netloc, parts.path, query, fragment))


def redact_url(url: str) -> str:
    """Return a URL with userinfo, query values, and fragment values redacted."""
    return _strip_url_query_values(url)


def _redact_opaque_match(match: re.Match[str]) -> str:
    token = match.group(0)
    if _SAFE_OPAQUE_RE.match(token):
        return token
    # Only redact high-entropy mixed strings, not plain hyphenated/underscored identifiers.
    has_digit = any(ch.isdigit() for ch in token)
    has_upper = any(ch.isupper() for ch in token)
    has_lower = any(ch.islower() for ch in token)
    if sum((has_digit, has_upper, has_lower)) >= 2:
        return "[REDACTED]"
    return token


def redact(
    text: Any,
    extra_secrets: tuple[str, ...] | list[str] | set[str] | None = None,
    *,
    strip_url_values: bool = True,
    redact_opaque: bool = False,
) -> str:
    """Redact credentials, auth headers, tokens, private keys, and URL query values."""
    out = "" if text is None else str(text)
    if not out:
        return ""
    if extra_secrets:
        for secret in sorted({str(s) for s in extra_secrets if s and len(str(s)) >= 4}, key=len, reverse=True):
            out = out.replace(secret, "[REDACTED]")
    out = _PRIVATE_KEY_BLOCK_RE.sub("[REDACTED_PRIVATE_KEY]", out)
    if strip_url_values:
        out = _URL_IN_TEXT_RE.sub(lambda m: _strip_url_query_values(m.group(0)), out)
        # Also catch standalone query/fragment fragments like ?token=abc or &key=xyz.
        out = _URL_PARAM_RE.sub(r"\1\2=[REDACTED]", out)
    out = _QUOTED_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}", out)
    out = _INLINE_HEADER_RE.sub(r"\1: [REDACTED]", out)
    out = _BEARER_BASIC_RE.sub(r"\1 [REDACTED]", out)
    out = _ASSIGNMENT_RE.sub(r"\1[REDACTED]", out)
    out = _JWT_RE.sub("[REDACTED_JWT]", out)
    out = _KEY_PREFIX_RE.sub("[REDACTED_TOKEN]", out)
    if redact_opaque:
        out = _OPAQUE_TOKEN_RE.sub(_redact_opaque_match, out)
    return out


def redact_value(
    value: Any,
    extra_secrets: tuple[str, ...] | list[str] | set[str] | None = None,
    *,
    strip_url_values: bool = True,
    redact_opaque: bool = False,
) -> Any:
    """Recursively redact dictionary values, lists, and strings."""
    if isinstance(value, dict):
        cleaned = {}
        for key, item in value.items():
            key_text = str(key)
            if _SENSITIVE_DICT_KEY_RE.search(key_text):
                cleaned[key] = "[REDACTED]" if item not in (None, "", [], {}) else item
            else:
                cleaned[key] = redact_value(
                    item,
                    extra_secrets=extra_secrets,
                    strip_url_values=strip_url_values,
                    redact_opaque=redact_opaque,
                )
        return cleaned
    if isinstance(value, list):
        return [
            redact_value(
                item,
                extra_secrets=extra_secrets,
                strip_url_values=strip_url_values,
                redact_opaque=redact_opaque,
            )
            for item in value
        ]
    if isinstance(value, tuple):
        return tuple(
            redact_value(
                item,
                extra_secrets=extra_secrets,
                strip_url_values=strip_url_values,
                redact_opaque=redact_opaque,
            )
            for item in value
        )
    if isinstance(value, str):
        return redact(
            value,
            extra_secrets=extra_secrets,
            strip_url_values=strip_url_values,
            redact_opaque=redact_opaque,
        )
    return value


def redact_and_truncate(
    text: Any,
    limit: int,
    extra_secrets: tuple[str, ...] | list[str] | set[str] | None = None,
    *,
    strip_url_values: bool = True,
    redact_opaque: bool = False,
) -> str:
    """Redact the complete text first, then slice to ``limit`` characters."""
    return redact(
        text,
        extra_secrets=extra_secrets,
        strip_url_values=strip_url_values,
        redact_opaque=redact_opaque,
    )[: max(0, int(limit))]


def sanitize_header_value(value: Any, limit: int = 200) -> str:
    """Strip CR/LF/control chars for safe email/HTTP header interpolation."""
    cleaned = re.sub(r"[\r\n\x00-\x1f\x7f]+", " ", str(value or "")).strip()
    return redact(cleaned, strip_url_values=True)[: max(0, int(limit))]
