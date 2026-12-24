#!/usr/bin/env python3
"""Smoke-test the FreePI Inference API (Hunter350's only AI provider).

Stdlib-only: runs on GitHub Actions, a laptop, or Termux (pkg install python).
Needs FREEPI_API_KEY in the environment (free key: freepi.ai/dashboard/api).
Verifies the free-unlimited lane model IDs (particle-1, deepseek-v4.1-flash,
glm-5.3-flash by default), the JSON contract the triage code depends on, and
Hunter350's own provider path. Prints a human-readable report; on GitHub
Actions it also emits ::notice:: / ::error:: annotations. Never prints the key.
"""
from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request

ON_ACTIONS = os.getenv("GITHUB_ACTIONS") == "true"
FREEPI_BASE_URL = "https://inference.freepi.ai/v1"
DEFAULT_WORKER_MODEL = "deepseek-v4.1-flash"
_REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)


def _note_mvp_limit(body: str) -> None:
    if "model_not_supported" in body:
        note("FreePI Inference API MVP limit hit: only deepseek-v4.1-flash is "
             "callable through the API today. particle-1 / glm-5.3-flash are "
             "CLI/Desktop /model picker lanes only. Fix: clear "
             "HUNTER350_ENGINEERING_MODEL / HUNTER350_AI_MODEL_FALLBACK or set "
             "them to an API-supported ID confirmed by this script.")


def emit(level: str, message: str) -> None:
    message = " ".join(str(message).split())
    secret = os.getenv("FREEPI_API_KEY", "").strip()
    if secret:
        message = message.replace(secret, "[REDACTED]")
    try:
        from hunter350.redaction import redact
        message = redact(message)
    except ImportError:
        pass
    message = message[:500]
    if ON_ACTIONS:
        print(f"::{level}::{message}")
    print(f"[{level.upper()}] {message}")


def note(message: str) -> None:
    emit("notice", message)


def fail(message: str) -> None:
    emit("error", message)


_ALLOWED_EFFORTS = {"", "low", "medium", "high"}


def call_chat(key: str, model: str, messages: list,
              max_tokens: int = 200, effort: str = "") -> dict:
    if effort not in _ALLOWED_EFFORTS:
        raise ValueError(f"Unsupported reasoning effort: {effort!r}")
    payload: dict = {"model": model, "messages": messages, "max_tokens": max_tokens}
    if effort:
        payload["reasoning_effort"] = effort
    req = urllib.request.Request(
        FREEPI_BASE_URL + "/chat/completions",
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
        "raw_content": content,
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


def _extract_json_object(text: str):
    decoder = json.JSONDecoder()
    for start, ch in enumerate(text):
        if ch == "{":
            try:
                value, _end = decoder.raw_decode(text, start)
            except ValueError:
                continue
            if isinstance(value, dict):
                return value
    return None


def check_json_contract(key: str, model: str, effort: str) -> bool:
    """Instruction-following over the default persona (JSON contract test)."""
    try:
        envelope = call_chat(key, model, [
            {"role": "system", "content": "You are a strict JSON API. Output only valid JSON, no other text."},
            {"role": "user", "content": 'Return exactly this JSON object and nothing else: {"recommendations": []}'},
        ], max_tokens=200, effort=effort)
        summary = summarize(f"json-contract[{model}]", envelope)
        parsed = _extract_json_object(summary["raw_content"].strip())
        if isinstance(parsed, dict) and "recommendations" in parsed:
            note("JSON contract: PASS - the model follows system instructions over its default persona.")
            return True
        fail("JSON contract: FAIL - the model ignored the JSON instruction "
             "(persona dominates); structured analysis would break.")
    except Exception as exc:  # noqa: BLE001 - report any failure mode
        fail(f"json-contract request failed: {type(exc).__name__}: {str(exc)[:200]}")
    return False


def check_output_length(key: str, model: str, effort: str) -> bool:
    """Output-length check (is there a small hard output cap?)."""
    try:
        envelope = call_chat(key, model, [
            {"role": "user", "content": "Write a 250-word story about a robot learning to paint."},
        ], max_tokens=4000, effort=effort)
        summary = summarize(f"long-output[{model}]", envelope)
        tokens = int(summary["completion_tokens"] or 0)
        if summary["finish_reason"] == "length" and tokens <= 128:
            fail(f"OUTPUT CAP CONFIRMED: the response truncated at {tokens} tokens - "
                 "too small for code or research JSON.")
            return False
        if tokens >= 150:
            note(f"output length: PASS ({tokens} completion tokens).")
        else:
            note(f"output length: UNCLEAR ({tokens} tokens, finish_reason="
                 f"{summary['finish_reason']}) - repeat with a longer prompt.")
        return True
    except urllib.error.HTTPError as exc:
        with exc:
            body = exc.read().decode(errors="replace")[:200]
        _note_mvp_limit(body)
        fail(f"long-output request -> HTTP {exc.code}: {body}")
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        fail(f"long-output request failed: {type(exc).__name__}: {str(exc)[:200]}")
    return False


def check_code(key: str, model: str, effort: str) -> bool:
    try:
        envelope = call_chat(key, model, [
            {"role": "system", "content": "You are a coding assistant. Output only code."},
            {"role": "user", "content": "Write a Python function add(a, b) that returns a + b."},
        ], max_tokens=400, effort=effort)
        summary = summarize(f"code[{model}]", envelope)
        if "def add" in summary["raw_content"]:
            note(f"code capability [{model}]: PASS - the model writes code on instruction.")
            return True
        fail(f"code capability [{model}]: FAIL - no code returned (see reply above).")
    except urllib.error.HTTPError as exc:
        with exc:
            body = exc.read().decode(errors="replace")[:200]
        _note_mvp_limit(body)
        fail(f"code request [{model}] -> HTTP {exc.code}: " + body)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
        fail(f"code request [{model}] failed: {type(exc).__name__}: {str(exc)[:200]}")
    return False


def main() -> int:
    key = os.getenv("FREEPI_API_KEY", "").strip()
    effort = os.getenv("HUNTER350_AI_REASONING_EFFORT", "").strip().lower()
    worker = os.getenv("FREEPI_MODEL", DEFAULT_WORKER_MODEL).strip() or DEFAULT_WORKER_MODEL
    brain = os.getenv("HUNTER350_ENGINEERING_MODEL", "").strip()
    fallback = os.getenv("HUNTER350_AI_MODEL_FALLBACK", "").strip()

    note(f"config: base_url={FREEPI_BASE_URL} api_key={'SET' if key else 'MISSING'} "
         f"worker={worker} brain={brain or 'unset (worker fallback)'} "
         f"fallback={fallback or 'unset'} reasoning_effort={effort or 'unset'}")
    if not key:
        fail("FREEPI_API_KEY is missing - it must be a GitHub Actions SECRET: "
             "Settings -> Secrets and variables -> Actions -> Secrets tab -> "
             "New repository secret named FREEPI_API_KEY. A Variables entry does "
             "NOT reach workflows; if the key was pasted as a Variable, delete it "
             "there and regenerate the key at freepi.ai/dashboard/api.")
        return 1
    if effort not in _ALLOWED_EFFORTS:
        fail(f"HUNTER350_AI_REASONING_EFFORT must be one of {sorted(_ALLOWED_EFFORTS)}.")
        return 1

    ok = True

    # 1. Key + free-unlimited model ID check.
    try:
        req = urllib.request.Request(
            FREEPI_BASE_URL + "/models",
            headers={"Authorization": "Bearer " + key},
        )
        with urllib.request.urlopen(req, timeout=60) as response:
            models = json.loads(response.read().decode())
        ids = [row.get("id") for row in (models.get("data") or []) if row.get("id")]
        note(f"key works; FreePI models include: {ids[:30]}")
        targets = [worker] + [m for m in (brain, fallback) if m]
        for target in targets:
            if ids and target not in ids:
                ok = False
                fail(f"model '{target}' is NOT in the list above - fix the env var. "
                     "The Inference API currently serves: deepseek-v4.1-flash.")
    except urllib.error.HTTPError as exc:
        with exc:
            body = (exc.read().decode(errors="replace")[:200]
                    if hasattr(exc, "read") else "")
        _note_mvp_limit(body)
        fail(f"GET /v1/models -> HTTP {exc.code} ({exc.reason}) - "
             + ("key rejected; recreate it at freepi.ai/dashboard/api" if exc.code in (401, 403)
                else "check the FreePI service status"))
        return 1
    except Exception as exc:  # noqa: BLE001
        fail(f"GET /v1/models failed: {type(exc).__name__}: {str(exc)[:200]}")
        return 1

    # 2. Worker model: JSON contract + output length + code capability.
    ok = check_json_contract(key, worker, effort) and ok
    ok = check_output_length(key, worker, effort) and ok
    ok = check_code(key, worker, effort) and ok

    # 3. Brain model check (engineering agent model, when set separately).
    if brain and brain != worker:
        ok = check_code(key, brain, effort) and ok
    elif brain:
        note(f"brain model {brain}: same as worker model - single-model setup.")

    # 4. Fallback model check (transient-5xx lane, when set separately).
    if fallback and fallback not in {worker, brain}:
        try:
            envelope = call_chat(key, fallback, [
                {"role": "user", "content": "Reply with exactly: OK"},
            ], max_tokens=20, effort=effort)
            summarize(f"fallback[{fallback}]", envelope)
            note(f"fallback model {fallback}: PASS")
        except urllib.error.HTTPError as exc:
            with exc:
                body = exc.read().decode(errors="replace")[:200]
            _note_mvp_limit(body)
            ok = False
            fail(f"fallback model {fallback} -> HTTP {exc.code}: " + body)
        except (urllib.error.URLError, TimeoutError, OSError, ValueError) as exc:
            ok = False
            fail(f"fallback model {fallback} failed: {type(exc).__name__}: {str(exc)[:200]}")

    # 5. Our real code path (only when the repo is importable).
    try:
        from hunter350 import ai_analysis
        try:
            result = ai_analysis.test_ai_provider_connections()
            note("hunter350 integration: " + result)
        except Exception as exc:  # noqa: BLE001
            ok = False
            fail(f"hunter350 integration: {type(exc).__name__}: {str(exc)[:200]}")
    except ImportError:
        note("hunter350 not importable here (standalone run) - raw endpoint tests above still apply.")

    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
