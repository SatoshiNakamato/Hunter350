"""Central secret and credential redaction for all persisted or rendered text."""
from __future__ import annotations

import re
from collections.abc import Iterable

_REDACTED = "[REDACTED]"
_SECRET_KEY = re.compile(
    r"""(?i)(["']?(?:access[_-]?token|refresh[_-]?token|api[_-]?key|client[_-]?secret|password|passwd|secret|token|authorization|proxy[_-]?authorization|cookie|set[_-]?cookie|session(?:[_-]?id)?|signature|private[_-]?key|credential)["']?\s*[:=]\s*)("(?:\\.|[^"\\])*"|'(?:\\.|[^'\\])*'|[^\s,;}\]]+)"""
)
_AUTH_HEADER = re.compile(
    r"(?i)(\b(?:proxy-)?authorization\s*:\s*)(?:bearer|basic|token)\s+[^\r\n,;]+"
)
_COOKIE_HEADER = re.compile(r"(?i)(\b(?:set-cookie|cookie)\s*:\s*)[^\r\n]+")
_BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
_KEY_PREFIXES = (
    re.compile(r"\b(?:sk_live_|rk_live_)[A-Za-z0-9_-]{8,}\b", re.I),
    re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b", re.I),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b", re.I),
    re.compile(r"\bgithub_pat_[A-Za-z0-9_]{20,}\b", re.I),
    re.compile(r"\bxox[baprs]-[A-Za-z0-9-]{10,}\b", re.I),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
)
_JWT = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_URL_PARAM = re.compile(r"([?&#])([A-Za-z][A-Za-z0-9_.~-]{0,63})=([^&#\s\"'<>]*)")
_CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def redact(value: object, secrets: Iterable[str] | None = None) -> str:
    """Redact credential assignments, headers, token formats, and URL values.

    Call this on the complete source string before applying any excerpt or
    storage-length limit. Explicitly supplied secret values are replaced first.
    """
    text = str(value or "")
    if secrets is not None:
        candidates = sorted(
            {secret for secret in secrets if isinstance(secret, str) and len(secret) >= 4},
            key=len,
            reverse=True,
        )
        for secret in candidates:
            text = text.replace(secret, _REDACTED)
    text = _CONTROL.sub("", text)
    text = _AUTH_HEADER.sub(r"\1[REDACTED]", text)
    text = _COOKIE_HEADER.sub(r"\1[REDACTED]", text)
    text = _SECRET_KEY.sub(
        lambda match: match.group(1)
        + (match.group(2)[0] + _REDACTED + match.group(2)[0]
           if match.group(2).startswith(("'", '"')) else _REDACTED),
        text,
    )
    text = _BEARER.sub("Bearer [REDACTED]", text)
    for pattern in _KEY_PREFIXES:
        text = pattern.sub(_REDACTED, text)
    text = _JWT.sub(_REDACTED, text)
    return _URL_PARAM.sub(r"\1\2=[REDACTED]", text)


def clean_identifier(value: object, limit: int = 512) -> str:
    """Normalize an opaque identifier without applying token-like text rules."""
    text = _CONTROL.sub("", str(value or "")).strip()
    return text[:max(1, min(int(limit), 4096))]
