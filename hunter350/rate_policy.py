"""Parse and apply program-published request pacing rules."""
from __future__ import annotations

import re


def policy_rate_limit(policy: str, configured_rate: int) -> tuple[int, str]:
    """Honor explicit RPS/RPM or per-N-second policy limits.

    Returns a request count and duration string suitable for pacing calculations.
    A policy limit is a ceiling, never permission to exceed other authorization
    or safety checks.
    """
    text = re.sub(r"\\s+", " ", str(policy or "").lower())
    pattern = re.compile(
        r"(?:(?:rate[\\s-]*limit(?:\\s*(?:of|:))?\\s*)?"
        r"(?:maximum|max|no more than|not exceed|up to|at most)\\s*)?"
        r"(\\d+)\\s*(?:http\\s*)?(?:requests?|reqs?)\\s*"
        r"(?:per|/|every)\\s*(?:(\\d+)\\s*)?"
        r"(second|seconds|sec|s|minute|minutes|min|m)\\b"
    )
    limits = []
    for match in pattern.finditer(text):
        count = max(1, int(match.group(1)))
        interval = max(1, int(match.group(2) or 1))
        unit = match.group(3)
        multiplier = 60 if unit in {"minute", "minutes", "min", "m"} else 1
        duration = interval * multiplier
        limits.append((count / duration, count, duration))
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
