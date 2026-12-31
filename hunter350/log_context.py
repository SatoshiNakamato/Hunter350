"""Small structured correlation context shared by worker and safe HTTP transport."""
from __future__ import annotations

import contextvars
import json
from collections.abc import Iterator
from contextlib import contextmanager

_FIELDS: contextvars.ContextVar[dict[str, str] | None] = contextvars.ContextVar(
    "hunter350_log_context", default=None
)


def current_fields() -> dict[str, str]:
    return dict(_FIELDS.get() or {})


def set_fields(**fields: str) -> None:
    merged = current_fields()
    merged.update({key: str(value) for key, value in fields.items()})
    _FIELDS.set(merged)


@contextmanager
def bind(**fields: str) -> Iterator[None]:
    merged = current_fields()
    merged.update({key: str(value) for key, value in fields.items()})
    token = _FIELDS.set(merged)
    try:
        yield
    finally:
        _FIELDS.reset(token)


def emit(event: str, **fields: object) -> None:
    """Print one JSON log record with stable deployment/cycle correlation."""
    row: dict[str, object] = current_fields()
    row.update(fields)
    row["event"] = event
    print(json.dumps(row, sort_keys=True, separators=(",", ":")), flush=True)
