#!/usr/bin/env python3
"""Smoke-test the configured OpenAI-compatible AI provider (e.g. an LLM router).

Stdlib-only: runs on GitHub Actions, a laptop, or Termux (pkg install python).
Needs HUNTER350_AI_BASE_URL / HUNTER350_AI_API_KEY / HUNTER350_AI_MODEL in the
environment. Prints a human-readable report; on GitHub Actions it also emits
::notice:: / ::error:: annotations so results are readable without log access.
Never prints the API key.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

ON_ACTIONS = os.getenv("GITHUB_ACTIONS") == "true"


def emit(level: str, message: str) -> None:
    message = " ".join(message.split())
    if ON_ACTIONS:
        print(f"::{level}::{message}")
    print(f"[{level.upper()}] {message}")


def note(message: str) -> None:
    emit("notice", message)


def fail(message: str) -> None:
    emit("error", message)


def call_chat(base_url: str, key: str, model: str, messages: list,
              max_tokens: int = 200, effort: str = "") -> dict:
    payload: dict = {"model": model, "messages": messages, "max_tokens": max_tokens}
    if effort:
        payload["reasoning_effort"] = effort
    req = urllib.request.Request(
        base_url.rstrip("/") + "/chat/completions",
        data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json", "Authorization": "Bearer " + key},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=120) as response:
        return json.loads(response.read().decode())


def summarize(label: str, envelope: dict) -> dict:
    choice = (envelope.get("choices") or [{}])[0]
    message = choice.get("message") or {}
    content = str(message.get("content") or "")
    usage = envelope.get("usage") or {}
    summary = {
        "label": label,
        "content": content.replace("\n", " ")[:240],
        "finish_reason": choice.get("finish_reason"),
        "completion_tokens": usage.get("completion_tokens"),
    }
    note(
        f"{label}: finish_reason={summary['finish_reason']} "
        f"completion_tokens={summary['completion_tokens']} "
        f"reply={summary['content']!r}"
    )
    return summary


def main() -> int:
    base_url = os.getenv("HUNTER350_AI_BASE_URL", "").strip()
    key = os.getenv("HUNTER350_AI_API_KEY", "").strip()
    model = os.getenv("HUNTER350_AI_MODEL", "").strip()
    effort = os.getenv("HUNTER350_AI_REASONING_EFFORT", "").strip()

    note(f"config: base_url={'SET' if base_url else 'MISSING'} "
         f"api_key={'SET' if key else 'MISSING'} model={model or 'MISSING'} "
         f"reasoning_effort={effort or 'unset'}")
    if not (base_url and key and model):
        missing = [
            name for name, value in (
                ("HUNTER350_AI_BASE_URL", base_url),
                ("HUNTER350_AI_API_KEY", key),
                ("HUNTER350_AI_MODEL", model),
            ) if not value
        ]
        fail("Configuration incomplete - missing " + ", ".join(missing) + ".")
        if "HUNTER350_AI_API_KEY" in missing:
            fail("HUNTER350_AI_API_KEY must be a GitHub Actions SECRET: Settings -> "
                 "Secrets and variables -> Actions -> Secrets tab -> New repository "
                 "secret named HUNTER350_AI_API_KEY. A Variables entry does NOT reach "
                 "workflows; if the key was pasted as a Variable, delete it there and "
                 "regenerate the key in the provider dashboard.")
        return 1

    # 1. Key + plan check.
    try:
        req = urllib.request.Request(
            base_url.rstrip("/") + "/models",
            headers={"Authorization": "Bearer " + key},
        )
        with urllib.request.urlopen(req, timeout=60) as response:
            models = json.loads(response.read().decode())
        ids = [row.get("id") for row in (models.get("data") or [])][:30]
        note(f"key works; plan models include: {ids}")
        if model not in ids:
            fail(f"model '{model}' is NOT in the list above - fix HUNTER350_AI_MODEL.")
    except urllib.error.HTTPError as exc:
        fail(f"GET /v1/models -> HTTP {exc.code} ({exc.reason}) - "
             + ("key rejected; recreate it in the provider dashboard" if exc.code in (401, 403)
                else "check the base URL and plan"))
        return 1

    # 2. Instruction-following over the default persona (JSON contract test).
    try:
        envelope = call_chat(base_url, key, model, [
            {"role": "system", "content": "You are a strict JSON API. Output only valid JSON, no other text."},
            {"role": "user", "content": 'Return exactly this JSON object and nothing else: {"recommendations": []}'},
        ], max_tokens=200)
        summary = summarize("json-contract", envelope)
        text = summary["content"].strip()
        parsed = None
        for start in range(len(text)):
            if text[start] == "{":
                try:
                    parsed = json.loads(text[start:text.rfind("}") + 1])
                    break
                except ValueError:
                    continue
        if isinstance(parsed, dict) and "recommendations" in parsed:
            note("JSON contract: PASS - the model follows system instructions over its default persona.")
        else:
            fail("JSON contract: FAIL - the model ignored the JSON instruction "
                 "(persona dominates); structured analysis would break.")
    except Exception as exc:  # noqa: BLE001 - report any failure mode
        fail(f"json-contract request failed: {type(exc).__name__}: {str(exc)[:200]}")

    # 3. Output-length check (is there a small hard output cap?).
    try:
        envelope = call_chat(base_url, key, model, [
            {"role": "user", "content": "Write a 250-word story about a robot learning to paint."},
        ], max_tokens=4000, effort=effort or "")
        summary = summarize("long-output", envelope)
        tokens = int(summary["completion_tokens"] or 0)
        if summary["finish_reason"] == "length" and tokens <= 128:
            fail(f"OUTPUT CAP CONFIRMED: the response truncated at {tokens} tokens - "
                 "too small for code or research JSON.")
        elif tokens >= 150:
            note(f"output length: PASS ({tokens} completion tokens).")
        else:
            note(f"output length: UNCLEAR ({tokens} tokens, finish_reason="
                 f"{summary['finish_reason']}) - repeat with a longer prompt.")
    except urllib.error.HTTPError as exc:
        body = exc.read().decode(errors="replace")[:200]
        fail(f"long-output request -> HTTP {exc.code}: {body}")

    # 4. Code capability check.
    try:
        envelope = call_chat(base_url, key, model, [
            {"role": "system", "content": "You are a coding assistant. Output only code."},
            {"role": "user", "content": "Write a Python function add(a, b) that returns a + b."},
        ], max_tokens=400, effort=effort or "")
        summary = summarize("code", envelope)
        if "def add" in summary["content"]:
            note("code capability: PASS - the model writes code on instruction.")
        else:
            fail("code capability: FAIL - no code returned (see reply above).")
    except urllib.error.HTTPError as exc:
        fail(f"code request -> HTTP {exc.code}: {exc.read().decode(errors='replace')[:200]}")

    # 4b. Brain model check (engineering agent model, when set separately).
    brain = os.getenv("HUNTER350_ENGINEERING_MODEL", "").strip()
    if brain and brain != model:
        try:
            envelope = call_chat(base_url, key, brain, [
                {"role": "system", "content": "You are a coding assistant. Output only code."},
                {"role": "user", "content": "Write a Python function add(a, b) that returns a + b."},
            ], max_tokens=400, effort=effort or "")
            summary = summarize(f"code[{brain}]", envelope)
            if "def add" in summary["content"]:
                note(f"brain model {brain}: PASS")
            else:
                fail(f"brain model {brain}: FAIL - no code returned (see reply above).")
        except urllib.error.HTTPError as exc:
            fail(f"brain model {brain} -> HTTP {exc.code}: "
                 + exc.read().decode(errors="replace")[:200])
    elif brain:
        note(f"brain model {brain}: same as worker model - single-model setup.")

    # 5. Our real code path (only when the repo is importable).
    try:
        # Optional: exercised only when the repository is importable.
        from hunter350 import ai_analysis
        try:
            result = ai_analysis.test_ai_provider_connections()
            note("hunter350 integration: " + result)
        except Exception as exc:  # noqa: BLE001
            fail(f"hunter350 integration: {type(exc).__name__}: {str(exc)[:200]}")
    except ImportError:
        note("hunter350 not importable here (standalone run) - raw endpoint tests above still apply.")

    note("smoke test finished")
    return 0


if __name__ == "__main__":
    sys.exit(main())
