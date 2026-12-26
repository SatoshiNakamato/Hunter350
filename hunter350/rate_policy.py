"""Parse and apply program-published request pacing rules."""
from __future__ import annotations

import math
import re
from fractions import Fraction

_UNIT_SECONDS = {
    "s": 1, "sec": 1, "secs": 1, "second": 1, "seconds": 1,
    "m": 60, "min": 60, "mins": 60, "minute": 60, "minutes": 60,
    "h": 3600, "hr": 3600, "hrs": 3600, "hour": 3600, "hours": 3600,
}

_REQUEST_RATE_RE = re.compile(
    r"(?:(?:rate[\s-]*limit(?:\s*(?:of|:))?\s*)?"
    r"(?:maximum|max|no more than|not exceed|up to|at most)\s*)?"
    r"(\d[\d,]*(?:\.\d+)?)\s*(?:http\s*)?(?:requests?|reqs?)\s*"
    r"(?:per|/|every)\s*(?:(a|an|\d[\d,]*(?:\.\d+)?)\s*)?"
    r"(hours?|hrs?|h|minutes?|mins?|m|seconds?|secs?|s)\b"
)

_SHORTHAND_RATE_RE = re.compile(
    r"\b(\d[\d,]*(?:\.\d+)?)\s*(rps|rpm|rph)\b"
)


def _format_duration(seconds: int) -> str:
    if seconds >= 3600 and seconds % 3600 == 0:
        return f"{seconds // 3600}h"
    if seconds >= 60 and seconds % 60 == 0:
        return f"{seconds // 60}m"
    return f"{max(1, seconds)}s"


def _rate_to_count_duration(rate_value: float) -> tuple[int, int]:
    """Represent a positive fractional RPS conservatively without rounding up."""
    if rate_value >= 1.0:
        return max(1, math.floor(rate_value)), 1
    # Convert decimals like 0.5 -> 1/2s, 500/3600 -> 1/8s (never faster than policy).
    min_seconds = max(1, math.ceil(1.0 / rate_value))
    return 1, min_seconds


def _parse_number(raw: str) -> Fraction | None:
    cleaned = str(raw or "").replace(",", "").strip().lower()
    if cleaned in {"", "a", "an"}:
        return Fraction(1)
    try:
        value = Fraction(cleaned)
    except (ValueError, ZeroDivisionError):
        return None
    return value if value > 0 else None


def _extract_rps_candidates(policy: str) -> list[tuple[Fraction, int, int]]:
    text = re.sub(r"[*_`#]", "", str(policy or "").lower())
    number_words = {
        "one": "1", "two": "2", "three": "3", "four": "4", "five": "5",
        "six": "6", "seven": "7", "eight": "8", "nine": "9", "ten": "10",
        "eleven": "11", "twelve": "12", "thirteen": "13", "fourteen": "14",
        "fifteen": "15", "sixteen": "16", "seventeen": "17", "eighteen": "18",
        "nineteen": "19", "twenty": "20",
    }
    for word, digit in number_words.items():
        text = re.sub(rf"\b{word}\b", digit, text)
    text = re.sub(r"\s+", " ", text)
    limits: list[tuple[Fraction, int, int]] = []
    for match in _REQUEST_RATE_RE.finditer(text):
        count = _parse_number(match.group(1))
        raw_interval = str(match.group(2) or "1").replace(",", "").strip().lower()
        interval = Fraction(1) if raw_interval in {"0", "0.0"} else _parse_number(raw_interval)
        unit_seconds = _UNIT_SECONDS.get(match.group(3), 1)
        if count is None or interval is None or count <= 0 or interval <= 0:
            continue
        rps = count / (interval * unit_seconds)
        # Preserve exact integer count/duration when possible (e.g. 5 / 10s).
        if count.denominator == 1 and interval.denominator == 1:
            int_count = int(count)
            int_duration = int(interval) * unit_seconds
            if int_count > 1 and rps < 1:
                if int_duration <= 60:
                    limits.append((rps, int_count, int_duration))
                else:
                    # Convert long windows like 500 / 3600s -> conservative floor 1 / 8s.
                    c, d = _rate_to_count_duration(float(rps))
                    limits.append((Fraction(c, d), c, d))
            else:
                limits.append((rps, int_count, int_duration))
        else:
            c, d = _rate_to_count_duration(float(rps))
            limits.append((Fraction(c, d), c, d))
    for match in _SHORTHAND_RATE_RE.finditer(text):
        count = _parse_number(match.group(1))
        if count is None or count <= 0:
            continue
        unit = match.group(2)
        unit_seconds = 1 if unit == "rps" else (60 if unit == "rpm" else 3600)
        rps = count / unit_seconds
        if count.denominator == 1 and rps >= 1:
            limits.append((rps, int(count), unit_seconds))
        else:
            c, d = _rate_to_count_duration(float(rps))
            limits.append((Fraction(c, d), c, d))
    return limits


def policy_rate_limit(policy: str, configured_rate: int) -> tuple[int, str]:
    """Honor explicit decimal/integer RPS/RPM/RPH or per-N-unit policy limits.

    Returns ``(count, duration_str)`` never exceeding either ``policy`` or
    ``configured_rate``.
    """
    base_rate = max(1, int(configured_rate))
    limits = _extract_rps_candidates(policy)
    if not limits:
        return base_rate, "1s"
    rps, count, duration = min(limits, key=lambda item: item[0])
    if rps < Fraction(base_rate, 1):
        return count, _format_duration(duration)
    return base_rate, "1s"


def request_delay_seconds(program_policy: str, asset_instruction: str, configured_rate: int) -> float:
    """Return the minimum spacing between requests for the strictest applicable limit."""
    count, duration = effective_rate_limit(program_policy, asset_instruction, configured_rate)
    match = re.fullmatch(r"(\\d+)([smh])", str(duration).strip().lower())
    if not match:
        return 1.0
    multiplier = {"s": 1, "m": 60, "h": 3600}[match.group(2)]
    return max(0.0, (int(match.group(1)) * multiplier) / max(1, int(count)))

def effective_rate_limit(
    program_policy: str, asset_instruction: str, configured_rate: int
) -> tuple[int, str]:
    """Return the strictest pacing limit across program policy, asset note, and config."""
    prog_count, prog_dur = policy_rate_limit(program_policy, configured_rate)
    asset_count, asset_dur = policy_rate_limit(asset_instruction, configured_rate)

    def _to_rps(count: int, duration: str) -> Fraction:
        match = re.fullmatch(r"(\d+)([smh])", duration)
        if not match:
            return Fraction(count, 1)
        mult = {"s": 1, "m": 60, "h": 3600}[match.group(2)]
        return Fraction(count, max(1, int(match.group(1)) * mult))

    if _to_rps(asset_count, asset_dur) < _to_rps(prog_count, prog_dur):
        return asset_count, asset_dur
    return prog_count, prog_dur
