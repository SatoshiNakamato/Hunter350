"""Parse and apply program-published request pacing rules."""
from __future__ import annotations

import re
from decimal import Decimal, InvalidOperation, ROUND_CEILING, ROUND_FLOOR


_RATE_PATTERN = re.compile(
    r"(?:(?:rate[\s-]*limit(?:\s*(?:of|:))?\s*)?"
    r"(?:maximum|max|no more than|not exceed|up to|at most)\s*)?"
    r"(?P<count>\d[\d,]*(?:\.\d+)?)\s*(?:http\s*)?(?:requests?|reqs?)\s*"
    r"(?:per|/|every)\s*(?:(?P<interval>\d+(?:\.\d+)?)\s*)?"
    r"(?P<unit>second|seconds|sec|s|minute|minutes|min|m|hour|hours|hr|h)\b"
)
_SHORTHAND_PATTERN = re.compile(r"(?P<count>\d[\d,]*(?:\.\d+)?)\s*(?P<unit>rps|rpm|rph)\b")


def _duration_text(seconds: int) -> str:
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds // 60}m"
    if seconds >= 60 and seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{seconds}s"


def _bounded_integer_rate(rate: Decimal) -> tuple[int, str]:
    """Represent fractional rates conservatively without ever rounding upward."""
    if rate <= 0:
        return 1, "1s"
    if rate >= 1:
        return max(1, int(rate.to_integral_value(rounding=ROUND_FLOOR))), "1s"
    seconds = int((Decimal(1) / rate).to_integral_value(rounding=ROUND_CEILING))
    return 1, _duration_text(max(1, seconds))


def policy_rate_limit(policy: str, configured_rate: int) -> tuple[int, str]:
    """Honor explicit RPS/RPM/hourly limits; returned pacing never exceeds them."""
    text = re.sub(r"[*_`#]", "", str(policy or "").lower())
    text = re.sub(r"\s+", " ", text)
    try:
        configured = max(Decimal(1), Decimal(str(configured_rate)))
    except (InvalidOperation, TypeError, ValueError):
        configured = Decimal(1)

    limits: list[tuple[Decimal, Decimal, Decimal]] = []
    for match in _RATE_PATTERN.finditer(text):
        try:
            count = Decimal(match.group("count").replace(",", ""))
            interval = Decimal(match.group("interval") or "1")
            if interval <= 0:
                interval = Decimal(1)
        except (InvalidOperation, ValueError):
            continue
        unit = match.group("unit")
        multiplier = (
            Decimal(3600) if unit in {"hour", "hours", "hr", "h"}
            else Decimal(60) if unit in {"minute", "minutes", "min", "m"}
            else Decimal(1)
        )
        duration = interval * multiplier
        if count > 0 and duration > 0:
            limits.append((count / duration, count, duration))

    for match in _SHORTHAND_PATTERN.finditer(text):
        try:
            count = Decimal(match.group("count").replace(",", ""))
        except InvalidOperation:
            continue
        multiplier = (
            Decimal(3600) if match.group("unit") == "rph"
            else Decimal(60) if match.group("unit") == "rpm"
            else Decimal(1)
        )
        if count > 0:
            limits.append((count / multiplier, count, multiplier))

    if not limits:
        return max(1, int(configured)), "1s"

    rate, count, duration = min(limits, key=lambda item: item[0])
    if rate >= configured:
        return max(1, int(configured)), "1s"
    if count == count.to_integral_value() and duration == duration.to_integral_value():
        return int(count), _duration_text(int(duration))
    return _bounded_integer_rate(rate)
