"""Evidence-first finding validation, explicit chain verification, and manual report rendering."""
from __future__ import annotations

import base64
import copy
import json
import re
from pathlib import Path
from urllib.parse import unquote, urlparse, urlsplit, urlunsplit

from .impact_gate import classify_finding

SECRET_HEADER = re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*.*$")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
TOKEN = re.compile(r"(?i)(access[_-]?token|refresh[_-]?token|session[_-]?token|id[_-]?token|api[_-]?key|password|passwd|client[_-]?secret|private[_-]?key|secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|token|secret)(\s*[=:]\s*)[^\s&,;]+")
# Well-known credential shapes, redacted wherever they appear (a finite
# key-name list cannot be the only line of defense for captured bodies).
BASIC_AUTH = re.compile(r"(?i)\bBasic\s+[A-Za-z0-9+/]{8,}={0,2}")
JWT_VALUE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b")
SECRET_FORMAT = re.compile(
    r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"
    r"|\bgh[pousr]_[A-Za-z0-9]{20,}\b"
    r"|\bsk-(?:ant-)?[A-Za-z0-9_-]{20,}\b"
    r"|\bxox[abpors]-[A-Za-z0-9-]{10,}\b"
)
# A quoted sensitive value runs to its closing quote, not to the first space:
# passwords and tokens may contain spaces or punctuation, and redacting only
# the first whitespace-delimited chunk would leak the remainder.
SENSITIVE_QUOTED = re.compile(
    r"(?i)((?:\"|'|\b)(?:access[_-]?token|refresh[_-]?token|session[_-]?token|id[_-]?token|"
    r"api[_-]?key|password|passwd|client[_-]?secret|private[_-]?key|"
    r"secret[_-]?access[_-]?key|aws[_-]?secret[_-]?access[_-]?key|token|secret)"
    r"\b(?:\"|'|\s)*\s*[:=]\s*)([\"'])((?:\\.|(?!\2)[^\\\r\n])+)\2"
)


class ReportError(ValueError):
    pass


def required(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ReportError(f"Missing required field: {key}")
    return value.strip()


def https_url(value, field):
    parsed = urlparse(value)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        raise ReportError(f"{field} must be an HTTPS URL without embedded credentials.")
    return value


def redact(text):
    text = SECRET_HEADER.sub(r"\1: [REDACTED]", text)
    text = BEARER.sub("Bearer [REDACTED]", text)
    text = BASIC_AUTH.sub("Basic [REDACTED]", text)
    text = JWT_VALUE.sub("[REDACTED]", text)
    text = SECRET_FORMAT.sub("[REDACTED]", text)
    text = SENSITIVE_QUOTED.sub(
        lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]{m.group(2)}", text
    )
    return TOKEN.sub(r"\1\2[REDACTED]", text)


def load_case(path):
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ReportError(f"Cannot read report JSON: {exc}") from exc
    if not isinstance(data, dict) or not isinstance(data.get("findings"), list):
        raise ReportError("Input must contain a findings array.")
    return data


def validate_case(case):
    findings = case.get("findings")
    if not isinstance(findings, list) or not findings:
        raise ReportError("At least one finding is required.")
    by_id = {}
    impact_fields = (
        "scope_authorized", "policy_allows_testing", "non_destructive",
        "reproducible", "actual_security_failure", "impact_demonstrated",
        "researcher_controlled_data", "alternative_explanations_checked",
    )
    for f in findings:
        if not isinstance(f, dict):
            raise ReportError("Every finding must be an object.")
        fid = required(f, "id")
        if fid in by_id:
            raise ReportError(f"Duplicate finding id: {fid}")
        by_id[fid] = f
        for key in ("title", "category", "description", "severity", "observed_at"):
            required(f, key)
        https_url(required(f, "target_url"), "target_url")
        https_url(required(f, "scope_url"), "scope_url")
        for key in impact_fields:
            if f.get(key) is not True:
                raise ReportError(f"{fid}: {key} must be explicitly true; finding is not submission-ready.")
        for key in ("reproduction_steps", "impact", "evidence"):
            if not isinstance(f.get(key), list) or not f[key]:
                raise ReportError(f"{fid}: {key} must be a non-empty array.")
        for key in ("impact_statement", "severity_rationale", "limitations"):
            required(f, key)
        for ref in f.get("references", []):
            https_url(required(ref, "url"), "reference URL")
        for ev in f["evidence"]:
            required(ev, "label")
            required(ev, "content")
        gate = f.get("finding_gate")
        if gate is not None:
            # Opt-in 7-question gate. Findings without a finding_gate
            # object keep the exact legacy validation above; when one is
            # supplied it must classify PASS, strengthening (never
            # weakening) the existing evidence requirements.
            if not isinstance(gate, dict):
                raise ReportError(f"{fid}: finding_gate must be an object.")
            decision = classify_finding({
                "vulnerability_class": gate.get("vulnerability_class") or gate.get("class") or f["category"],
                "claimed_severity": gate.get("claimed_severity") or f["severity"],
                "scope_confirmed": f["scope_authorized"],
                "in_scope_asset": f["scope_authorized"],
                "policy_allows_test": f["policy_allows_testing"],
                "reproducible": f["reproducible"],
                "actual_security_failure": f["actual_security_failure"],
                "demonstrated_impact": f["impact_demonstrated"],
                "researcher_controlled_data": f["researcher_controlled_data"],
                "alternative_explanations_checked": f["alternative_explanations_checked"],
                "evidence_artifact": f["evidence"][0].get("label", ""),
                "impact_statement": f["impact_statement"],
                "reproduction_steps": f["reproduction_steps"],
                "http_reproduction": gate.get("http_reproduction", f["reproducible"]),
                "program_impact_recognized": gate.get("program_impact_recognized"),
                "unjustified_privilege_assumption": gate.get("unjustified_privilege_assumption"),
                "known_or_intended": gate.get("known_or_intended"),
                "excluded_by_program_policy": gate.get("excluded_by_program_policy"),
                "impact_demonstrated_beyond_status": gate.get(
                    "impact_demonstrated_beyond_status", f["impact_demonstrated"]),
                "primitive_only": gate.get("primitive_only", False),
                "chain_demonstrated": gate.get("chain_demonstrated", False),
                "two_account_demonstrated": gate.get("two_account_demonstrated"),
                "unauthenticated_endpoint": gate.get("unauthenticated_endpoint"),
                "auth_inference_from_validation_error": gate.get("auth_inference_from_validation_error"),
                "auth_probe_well_formed": gate.get("auth_probe_well_formed"),
            })
            if not decision.reportable:
                reasons = "; ".join(decision.reasons) or "requirements not met"
                raise ReportError(f"{fid}: finding gate {decision.outcome}: {reasons}")
    for f in findings:
        related_ids = f.get("related_ids", [])
        if not isinstance(related_ids, list):
            raise ReportError(f"{f['id']}: related_ids must be an array.")
        for related in related_ids:
            if related not in by_id or related == f["id"]:
                raise ReportError(f"{f['id']}: invalid related finding id {related}.")

    edges = case.get("chain_edges", [])
    if not isinstance(edges, list):
        raise ReportError("chain_edges must be an array.")
    if edges:
        if case.get("chain_impact_demonstrated") is not True:
            raise ReportError("A vulnerability chain requires demonstrated combined impact.")
        required(case, "chain_assessment")
        chain_evidence = case.get("chain_evidence")
        if not isinstance(chain_evidence, list) or not chain_evidence:
            raise ReportError("A vulnerability chain requires separate end-to-end evidence.")
        for evidence in chain_evidence:
            if not isinstance(evidence, dict):
                raise ReportError("Each chain evidence item must be an object.")
            required(evidence, "label")
            required(evidence, "content")
        for edge in edges:
            if not isinstance(edge, dict):
                raise ReportError("Every chain edge must be an object.")
            source, target = required(edge, "from"), required(edge, "to")
            if source not in by_id or target not in by_id or source == target:
                raise ReportError("Chain edge references an unknown or identical finding.")
            required(edge, "dependency")
            if edge.get("demonstrated") is not True:
                raise ReportError("Every chain dependency must be demonstrated, not hypothesized.")
    elif case.get("chain_impact_demonstrated") is True or case.get("chain_evidence"):
        raise ReportError("Chain impact/evidence cannot be asserted without explicit chain_edges.")
    if case.get("retractions") is not None:
        # Validate now (rendering reuses the same checks); malformed
        # retraction entries fail closed instead of being dropped.
        render_retraction_appendix(case["retractions"])
    return findings


def render_report(case):
    findings = validate_case(case)
    program = case.get("program", {})
    name = str(program.get("name") or "Program not specified")
    program_url = https_url(required(program, "url"), "program.url")
    lines = [
        "# Hunter-350 — Vulnerability Validation Report", "",
        f"**Program:** [{name}]({program_url})",
        f"**Generated:** {case.get('generated_at', 'Not supplied')}",
        "**Submission status: NOT SUBMITTED — manual review only.**", "",
        "> Submission-readiness gate passed. Recheck current program policy, scope, and evidence before submission.", ""
    ]
    by_id = {f["id"]: f for f in findings}
    for f in findings:
        lines += [f"## {f['id']} — {f['title']}", "",
            f"- **Bug type:** {f['category']}", f"- **Severity assessment:** {f['severity']}",
            f"- **Severity confidence:** {f.get('severity_confidence', 'Not separately rated')}",
            f"- **Severity basis:** {f.get('severity_basis', 'Researcher assessment; compare with the program rubric')}",
            f"- **CWE:** {f.get('cwe', 'Not mapped')}",
            f"- **CVSS:** {f.get('cvss', 'Not calculated')}",
            f"- **Affected component:** {f.get('affected_component', 'See affected URL and technical details')}",
            f"- **Affected URL:** [{f['target_url']}]({f['target_url']})",
            f"- **Program scope/policy:** [{f['scope_url']}]({f['scope_url']})",
            f"- **Observed:** {f['observed_at']}", "",
            "### Technical details", f["description"], "",
            "### Reproduction / PoC steps"]
        lines += [f"{i}. {step}" for i, step in enumerate(f["reproduction_steps"], 1)]
        lines += ["", "### Demonstrated impact", f["impact_statement"]] + [f"- {x}" for x in f["impact"]]
        lines += ["", "### Evidence (credentials redacted)"]
        for ev in f["evidence"]:
            lines += [f"**{ev['label']}**", "", "~~~~text", redact(ev["content"]), "~~~~", ""]
        lines += ["### Severity rationale", f["severity_rationale"], "",
                   "### Remediation", f.get("remediation", "Not supplied."), "",
                   "### Limitations", f["limitations"], ""]
        if f.get("related_ids"):
            lines += ["### Related findings (relationship does not itself prove a chain)"]
            for rid in f["related_ids"]:
                lines.append(f"- **{rid} — {by_id[rid]['title']}**: {f.get('chain_explanation', 'Related for researcher review; no end-to-end chain claim is made.')}")
            lines.append("")
        if f.get("references"):
            lines += ["### Supporting links"] + [f"- [{r.get('title') or r['url']}]({r['url']})" for r in f["references"]] + [""]
        lines += ["---", ""]

    edges = case.get("chain_edges", [])
    if edges:
        lines += ["## Demonstrated vulnerability chain", "", case["chain_assessment"], "",
            "### Demonstrated dependencies"]
        for edge in edges:
            lines.append(f"- **{edge['from']} → {edge['to']}**: {edge['dependency']}")
        lines += ["", "### End-to-end chain evidence"]
        for ev in case["chain_evidence"]:
            lines += [f"**{ev['label']}**", "", "~~~~text", redact(ev["content"]), "~~~~", ""]
        lines += ["Combined severity is not automatically escalated; map demonstrated impact to the program rubric.", ""]
    elif len(findings) > 1:
        lines += ["## Related findings — chain not established", "",
            "These findings are reported together for context. The data does not establish a demonstrated end-to-end vulnerability chain.", ""]

    if case.get("retractions"):
        lines += [render_retraction_appendix(case["retractions"]), ""]

    lines += ["## Manual report submission checklist", "",
        "- Re-open the current program policy and verify every asset is in scope.",
        "- Confirm testing used researcher-controlled accounts/resources and synthetic data.",
        "- Verify every PoC step and evidence item; remove sensitive information.",
        "- Compare demonstrated impact with the program severity rubric; severity is an evidence-based assessment, not a guaranteed program rating.",
        "- Duplicate status does not suppress an otherwise validated finding in Hunter350; the program owner may still independently decide report eligibility.",
        "- Submit manually only after your review.", "",
        "**Hunter-350 has no report-submission action and will not submit to any external platform.**"]
    return "\n".join(lines)


def build_report(path):
    return render_report(load_case(path))


# --- HAR sanitization -------------------------------------------------------
# A captured HAR preserves a reproducible request/response exchange, but in
# raw form it also preserves every credential it carried. sanitize_har()
# returns a *redacted copy* for evidence handling: sensitive header/cookie/
# parameter values are replaced (matched by exact name, normalized name, and
# credential-like substrings - not only a finite list), URL query/form values
# and credential-bearing path segments are replaced, base64 bodies are
# decoded, redacted, and re-encoded, and every remaining string is swept
# through redact(). Method, path shape, status, and structure are preserved
# so the exchange stays checkable.
#
# This is best-effort redaction, NOT proof that a capture is safe to share:
# the output carries a _hunter350_sanitization note saying so, and heuristic
# detections (opaque URL path segments, unparseable base64 bodies, unparsed
# structures) are flagged for manual review. Malformed or ambiguous
# structures fail closed with ReportError instead of passing through.

HAR_SENSITIVE_NAMES = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "access_token", "refresh_token",
    "session_token", "id_token", "client_secret", "password", "passwd",
    "token", "secret", "api_key", "apikey",
})
_HAR_SENSITIVE_WORDS = (
    "token", "secret", "password", "passwd", "credential",
    "authorization", "auth", "session", "apikey", "cookie", "captcha",
)
_EMAIL_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_PATH_SECRET_PREV_SEGMENTS = frozenset({
    "token", "reset", "confirm", "verify", "auth", "session",
    "password", "secret", "key", "otp", "code", "credential", "credentials",
})


def _har_is_sensitive_name(name) -> bool:
    """Exact, normalized, or credential-substring name match (fail-safe)."""
    text = str(name or "")
    if text.strip().lower() in HAR_SENSITIVE_NAMES:
        return True
    normalized = re.sub(r"[^a-z0-9]", "", text.lower())
    if not normalized:
        return False
    return any(word in normalized for word in _HAR_SENSITIVE_WORDS)


def _har_clean_text(value) -> str:
    """Redact secrets/formats and mask email addresses in free text."""
    return _EMAIL_RE.sub("[REDACTED]", redact(str(value or "")))


def _har_path_segment_is_opaque(segment: str) -> bool:
    """Heuristic: long mixed-charset segments usually carry identifiers."""
    seg = str(segment or "").strip()
    if len(seg) < 24:
        return False
    if JWT_VALUE.search(seg) or SECRET_FORMAT.search(seg):
        return True
    has_digit = any(ch.isdigit() for ch in seg)
    has_lower = any(ch.islower() for ch in seg)
    has_upper = any(ch.isupper() for ch in seg)
    has_letter = has_lower or has_upper
    return bool(
        has_digit and has_letter
        and ((has_lower and has_upper) or "-" in seg or "_" in seg or len(seg) >= 40)
    )


def _har_safe_path(path: str, reasons: set) -> str:
    if not path:
        return path
    out = []
    previous = ""
    for segment in str(path).split("/"):
        decoded = unquote(segment)
        if (
            previous.lower() in _PATH_SECRET_PREV_SEGMENTS
            or _har_path_segment_is_opaque(decoded)
            or JWT_VALUE.search(decoded)
            or SECRET_FORMAT.search(decoded)
        ):
            out.append("[REDACTED]")
            reasons.add("url_path_segment_redacted")
        elif segment:
            out.append(_har_clean_text(segment))
        else:
            out.append(segment)
        previous = decoded
    return "/".join(out)


def _har_safe_url(value, reasons: set) -> str:
    try:
        parsed = urlsplit(str(value or ""))
    except (TypeError, ValueError):
        reasons.add("url_unparseable")
        return "[URL REDACTED]"
    names = []
    for pair in parsed.query.split("&") if parsed.query else []:
        name = _har_clean_text(pair.split("=", 1)[0])[:80]
        if name and name not in names:
            names.append(name)
    query = "&".join(f"{name}=[REDACTED]" for name in names[:30])
    safe_path = _har_safe_path(parsed.path or "/", reasons)
    if not parsed.hostname:
        return urlunsplit(("", "", safe_path, query, ""))
    netloc = parsed.hostname
    try:
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
    except ValueError:
        reasons.add("url_unparseable")
        return "[URL REDACTED]"
    return urlunsplit((parsed.scheme, netloc, safe_path, query, ""))


def _har_clean_headers(headers, reasons: set):
    if isinstance(headers, dict):
        return {
            str(name): (
                "[REDACTED]" if _har_is_sensitive_name(name)
                else _har_clean_text(str(value))
            )
            for name, value in headers.items()
        }
    if isinstance(headers, list):
        cleaned = []
        for header in headers:
            if isinstance(header, dict) and "name" in header:
                item = dict(header)
                if _har_is_sensitive_name(item.get("name")):
                    item["value"] = "[REDACTED]"
                elif isinstance(item.get("value"), str):
                    item["value"] = _har_clean_text(item["value"])
                if isinstance(item.get("comment"), str):
                    item["comment"] = _har_clean_text(item["comment"])
                cleaned.append(item)
            else:
                reasons.add("unparsed_header_entry")
                cleaned.append(header)
        return cleaned
    raise ReportError("HAR headers must be an array or object.")


def _har_clean_cookies(cookies):
    if not isinstance(cookies, list):
        raise ReportError("HAR cookies must be an array.")
    cleaned = []
    for cookie in cookies:
        if isinstance(cookie, dict) and "value" in cookie:
            item = dict(cookie)
            item["value"] = "[REDACTED]"
            cleaned.append(item)
        else:
            cleaned.append(cookie)
    return cleaned


def _har_clean_named_values(rows, *, redact_all: bool):
    if not isinstance(rows, list):
        raise ReportError("HAR parameter lists must be arrays.")
    cleaned = []
    for row in rows:
        if isinstance(row, dict) and "name" in row:
            item = dict(row)
            if isinstance(item.get("value"), str):
                item["value"] = (
                    "[REDACTED]"
                    if (redact_all or _har_is_sensitive_name(item.get("name")))
                    else _har_clean_text(item["value"])
                )
            cleaned.append(item)
        else:
            cleaned.append(row)
    return cleaned


def _har_clean_body(text, encoding, reasons: set) -> str:
    """Clean a body; base64 bodies are decoded, redacted, re-encoded."""
    if str(encoding or "").lower() != "base64":
        return _har_clean_text(text)
    try:
        decoded = base64.b64decode(str(text or ""), validate=True).decode("utf-8")
    except Exception:  # noqa: BLE001 - uninspectable body must not pass through
        reasons.add("base64_body_unparseable_dropped")
        return ""
    cleaned = _har_clean_text(decoded)
    return base64.b64encode(cleaned.encode("utf-8")).decode("ascii")


def _har_sweep(value, reasons: set, key_hint: str = "", depth: int = 0,
               sensitive: bool = False):
    """Recursively text-clean every remaining string in an entry.

    Structured fields (headers, cookies, parameters, URLs, bodies) are
    handled before the sweep; the sweep is the safety net for nested or
    extension structures (initiator URLs, comments, custom fields) that
    the structured pass does not know about. Every scalar leaf under a
    credential-like key (``_har_is_sensitive_name``) - string, number,
    boolean, or null - is replaced outright, and sensitivity is inherited
    by nested dicts/lists below such a key, so extension structures
    cannot smuggle secrets (including numeric OTP/PIN values) past the
    structured pass. Depth is bounded so a pathological nest fails
    closed instead of recursing without limit.
    """
    if depth > 50:
        raise ReportError("HAR structure is nested too deeply to sanitize safely.")
    if isinstance(value, dict):
        return {
            str(key): _har_sweep(
                item, reasons, str(key), depth + 1,
                sensitive or _har_is_sensitive_name(key),
            )
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [
            _har_sweep(item, reasons, key_hint, depth + 1, sensitive)
            for item in value
        ]
    # Scalar leaf (string, number, boolean, or null): a sensitive
    # context redacts every type, not only strings.
    if sensitive or _har_is_sensitive_name(key_hint):
        reasons.add("sensitive_key_value_redacted")
        return "[REDACTED]"
    if isinstance(value, str):
        if key_hint.lower() in {"url", "redirecturl"}:
            return _har_safe_url(value, reasons)
        return _har_clean_text(value)
    return value


def sanitize_har(har) -> dict:
    """Return a redacted copy of a HAR document (input never modified).

    Raises ReportError for anything that is not HAR-shaped, or whose
    structure is ambiguous (wrong-typed request/response/headers/
    cookies/parameters, excessive nesting), so an unsanitized capture
    can never pass through by accident. Successful completion means
    redaction was applied - it is NOT a guarantee that no secret or
    personal data remains; the returned log carries a
    ``_hunter350_sanitization`` note to that effect, with manual-review
    reasons when heuristic detections fired.
    """
    if not isinstance(har, dict):
        raise ReportError("HAR input must be an object.")
    log = har.get("log")
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ReportError("HAR input must contain a log.entries array.")
    cleaned = copy.deepcopy(har)
    reasons: set[str] = set()
    cleaned_entries = []
    for entry in cleaned["log"]["entries"]:
        if not isinstance(entry, dict):
            raise ReportError("Every HAR entry must be an object.")
        for side in ("request", "response"):
            if side in entry and not isinstance(entry[side], dict):
                raise ReportError(f"HAR entry {side} must be an object.")
        request = entry.get("request")
        if isinstance(request, dict):
            if "url" in request:
                request["url"] = _har_safe_url(request.get("url"), reasons)
            if "headers" in request:
                request["headers"] = _har_clean_headers(request["headers"], reasons)
            if "cookies" in request:
                request["cookies"] = _har_clean_cookies(request["cookies"])
            if "queryString" in request:
                request["queryString"] = _har_clean_named_values(
                    request["queryString"], redact_all=True
                )
            post_data = request.get("postData")
            if isinstance(post_data, dict):
                if isinstance(post_data.get("text"), str):
                    post_data["text"] = _har_clean_body(
                        post_data["text"], post_data.get("encoding"), reasons
                    )
                if "params" in post_data:
                    post_data["params"] = _har_clean_named_values(
                        post_data["params"], redact_all=False
                    )
        response = entry.get("response")
        if isinstance(response, dict):
            if "headers" in response:
                response["headers"] = _har_clean_headers(response["headers"], reasons)
            if "cookies" in response:
                response["cookies"] = _har_clean_cookies(response["cookies"])
            if "redirectURL" in response:
                response["redirectURL"] = _har_safe_url(response.get("redirectURL"), reasons)
            content = response.get("content")
            if isinstance(content, dict) and isinstance(content.get("text"), str):
                content["text"] = _har_clean_body(
                    content["text"], content.get("encoding"), reasons
                )
        cleaned_entries.append(_har_sweep(entry, reasons))
    cleaned["log"]["entries"] = cleaned_entries
    cleaned["log"]["_hunter350_sanitization"] = {
        "status": "manual_review_required" if reasons else "redactions_applied",
        "review_reasons": sorted(reasons),
        "note": (
            "Best-effort redaction only; this does not establish that the "
            "capture is safe to share. Verify manually before attaching."
        ),
    }
    return cleaned


def _report_safe_text(value) -> str:
    """Redact secrets and mask email addresses in report-bound text."""
    return _EMAIL_RE.sub("[REDACTED]", redact(str(value or "")))


def render_retraction_appendix(retractions) -> str:
    """Render retained retractions: withdrawn findings are never silently dropped.

    Each item must name the finding and the disproving evidence. The
    original signal, why it looked valid, and the date default to
    "Not recorded" when absent. Every user-supplied field is redacted
    (secrets and email addresses) before rendering, so a retraction
    cannot reintroduce credentials or personal data into a report.
    """
    if not isinstance(retractions, list) or not retractions:
        raise ReportError("At least one retraction is required.")
    lines = [
        "## Appendix — Retracted findings (retained for audit)",
        "",
        "The findings below were investigated and withdrawn. They are kept "
        "visible, with the evidence that disproved them, rather than being "
        "silently removed.",
        "",
    ]
    for item in retractions:
        if not isinstance(item, dict):
            raise ReportError("Every retraction must be an object.")
        lines += [
            f"### Retracted: {_report_safe_text(required(item, 'name'))}",
            "",
            f"- **Original signal:** {_report_safe_text(item.get('original_signal') or 'Not recorded')}",
            f"- **Disproving evidence:** {_report_safe_text(required(item, 'disproving_evidence'))}",
            f"- **Why it looked valid:** {_report_safe_text(item.get('why_it_looked_valid') or 'Not recorded')}",
            f"- **Retraction date:** {_report_safe_text(item.get('date') or 'Not recorded')}",
            "",
        ]
    return "\n".join(lines)
