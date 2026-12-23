"""Parse and apply program-published request pacing rules."""
from __future__ import annotations

import re
from fractions import Fraction


def policy_rate_limit(policy: str, configured_rate: int) -> tuple[int, str]:
    """Honor explicit RPS/RPM or per-N-second policy limits.

    Returns a request count and duration string suitable for pacing calculations.
    A policy limit is a ceiling, never permission to exceed other authorization
    or safety checks.
    """
    text = re.sub(r"\s+", " ", str(policy or "").lower())
    pattern = re.compile(
        r"(?:(?:rate[\s-]*limit(?:\s*(?:of|:))?\s*)?"
        r"(?:maximum|max|no more than|not exceed|up to|at most)\s*)?"
        r"(\d+(?:\.\d+)?)\s*(?:http\s*)?(?:requests?|reqs?)\s*"
        r"(?:per|/|every)\s*(?:(\d+)\s*)?"
        r"(second|seconds|sec|s|minute|minutes|min|m)\b"
    )
    limits = []
    for match in pattern.finditer(text):
        rate = Fraction(match.group(1)).limit_denominator(1000)
        interval = max(1, int(match.group(2) or 1))
        unit = match.group(3)
        multiplier = 60 if unit in {"minute", "minutes", "min", "m"} else 1
        duration = interval * multiplier
        # 0.5 req/s -> 1 request per 2 seconds; 1.5 req/s -> 3 per 2 seconds.
        numerator = rate.numerator
        denominator = rate.denominator * duration
        limits.append((numerator / denominator, numerator, denominator))
    if not limits:
        return max(1, int(configured_rate)), "1s"
    _, count, duration = min(limits, key=lambda item: item[0])
    if count / duration < max(1, int(configured_rate)):
        duration_text = (
            f"{duration // 60}m"
            if duration >= 60 and duration % 60 == 0
            else f"{duration}s"
        )
        return count, duration_text
    return max(1, int(configured_rate)), "1s"
