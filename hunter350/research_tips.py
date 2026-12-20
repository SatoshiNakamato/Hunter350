"""Operator-supplied research tips: the bot's learned technique library.

Tips live in ``resources/research_tips/*.json``. The operator adds more over
time, and the autonomous engineering bot may create additional tip files
(append-only learning artifacts). The loader reads every tip file, validates
structure fail-closed, dedupes by id, and exposes class-filtered prompt
material so the research brain can apply the operator's methodology.

Usage rules are part of the data itself: tips are hypothesis-generation
methodology for in-scope assets only; they never constitute authorization or
proof, and every technique is applied non-destructively against
researcher-owned accounts, synthetic records, or the operator's own
identifiers.
"""
from __future__ import annotations

import json
from pathlib import Path

TIPS_DIR = Path(__file__).resolve().parents[1] / "resources" / "research_tips"
MAX_TIPS_IN_PROMPT = 6
MAX_TIPS_TOTAL = 200

_CACHE: dict[str, tuple[float, list[dict]]] = {}


def _valid_tip(tip: object) -> dict | None:
    if not isinstance(tip, dict):
        return None
    tip_id = str(tip.get("id") or "").strip()
    title = str(tip.get("title") or "").strip()
    technique = str(tip.get("technique") or "").strip()
    if not tip_id or not title or not technique:
        return None
    classes = [str(c).strip().lower()[:60] for c in (tip.get("classes") or [])[:12]
               if isinstance(c, str) and str(c).strip()]
    steps = [str(s).strip()[:400] for s in (tip.get("how_to_test") or [])[:10]
             if isinstance(s, str) and str(s).strip()]
    guardrails = str(tip.get("guardrails") or "").strip()
    if not guardrails:
        return None
    signals = [str(s).strip()[:200] for s in (tip.get("impact_signals") or [])[:6]
               if isinstance(s, str) and str(s).strip()]
    return {
        "id": tip_id[:100],
        "title": title[:200],
        "category": str(tip.get("category") or "").strip()[:80],
        "classes": classes,
        "technique": technique[:1200],
        "how_to_test": steps,
        "impact_signals": signals,
        "guardrails": guardrails[:600],
    }


def _load_directory(directory: Path) -> list[dict]:
    tips: list[dict] = []
    seen: set[str] = set()
    if not directory.is_dir():
        return tips
    for path in sorted(directory.glob("*.json")):
        try:
            signature = (path.stat().st_mtime, path.stat().st_size)
            document = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        cache_key = f"{path}|{signature[0]}|{signature[1]}"
        cached = _CACHE.get(cache_key)
        rows = cached[1] if cached else None
        if rows is None:
            if not isinstance(document, dict) or not isinstance(document.get("tips"), list):
                continue
            rows = []
            for raw in document["tips"][:100]:
                tip = _valid_tip(raw)
                if tip and tip["id"] not in seen:
                    seen.add(tip["id"])
                    rows.append(tip)
            _CACHE.clear()  # keep the cache small; only the newest signature matters per file
            _CACHE[cache_key] = (signature[0], rows)
        tips.extend(rows)
        if len(tips) >= MAX_TIPS_TOTAL:
            break
    return tips[:MAX_TIPS_TOTAL]


def load_research_tips() -> list[dict]:
    """Load and validate every tip file; missing or corrupt files are skipped."""
    return _load_directory(TIPS_DIR)


def tips_for_classes(classes: list[str] | None, limit: int = MAX_TIPS_IN_PROMPT) -> list[dict]:
    """Tips whose class tags overlap the candidate classes; falls back to all."""
    wanted = {str(c).strip().lower() for c in (classes or []) if str(c).strip()}
    tips = load_research_tips()
    if wanted:
        matched = [t for t in tips if wanted.intersection(t["classes"])]
        if matched:
            tips = matched
    return tips[:max(1, min(int(limit), 12))]


def tips_prompt_block(classes: list[str] | None = None, limit: int = MAX_TIPS_IN_PROMPT) -> str:
    """Compact prompt material: technique, test steps, and guardrails per tip."""
    tips = tips_for_classes(classes, limit)
    if not tips:
        return ""
    rows = []
    for tip in tips:
        rows.append({
            "id": tip["id"], "title": tip["title"], "classes": tip["classes"],
            "technique": tip["technique"], "how_to_test": tip["how_to_test"],
            "impact_signals": tip["impact_signals"], "guardrails": tip["guardrails"],
        })
    return (
        "Operator-supplied technique tips (trusted methodology, LEADS ONLY - never "
        "authorization or proof; every step stays non-destructive, in-scope, bounded, "
        "and limited to researcher-owned accounts, synthetic records, or the operator's "
        "own identifiers; honor every guardrail):\n"
        + json.dumps(rows, separators=(",", ":"))
    )
