"""Evidence-first finding validation, explicit chain verification, and manual report rendering."""
from __future__ import annotations

import copy
import json
import re
from pathlib import Path
from urllib.parse import urlparse, urlsplit, urlunsplit

SECRET_HEADER = re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*.*$")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
TOKEN = re.compile(r"(?i)(access_token|refresh_token|session[_-]?token|id[_-]?token|api[_-]?key|password|passwd|client_secret|private[_-]?key|secret[_-]?access[_-]?key|token|secret)(\s*[=:]\s*)[^\s&,;]+")
# A quoted sensitive value runs to its closing quote, not to the first space:
# passwords and tokens may contain spaces or punctuation, and redacting only
# the first whitespace-delimited chunk would leak the remainder.
SENSITIVE_QUOTED = re.compile(
    r"(?i)((?:\"|'|\b)(?:access_token|refresh_token|session[_-]?token|id[_-]?token|"
    r"api[_-]?key|password|passwd|client_secret|private[_-]?key|"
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
# returns a copy safe to attach to evidence or a report: header and cookie
# values for sensitive names are replaced, URL query and form values are
# replaced (parameter names retained), credentials embedded in a URL netloc
# are dropped, and free-text bodies/comments pass through redact(). Method,
# path, status, and structure are preserved so the exchange stays checkable.

HAR_SENSITIVE_NAMES = frozenset({
    "authorization", "proxy-authorization", "cookie", "set-cookie",
    "x-api-key", "x-auth-token", "access_token", "refresh_token",
    "session_token", "id_token", "client_secret", "password", "passwd",
    "token", "secret", "api_key", "apikey",
})


def _har_safe_url(value) -> str:
    try:
        parsed = urlsplit(str(value or ""))
    except (TypeError, ValueError):
        return "[URL REDACTED]"
    names = []
    for pair in parsed.query.split("&") if parsed.query else []:
        name = redact(pair.split("=", 1)[0])[:80]
        if name and name not in names:
            names.append(name)
    query = "&".join(f"{name}=[REDACTED]" for name in names[:30])
    if not parsed.hostname:
        return urlunsplit(("", "", parsed.path or "/", query, ""))
    netloc = parsed.hostname
    try:
        if parsed.port:
            netloc = f"{netloc}:{parsed.port}"
    except ValueError:
        return "[URL REDACTED]"
    return urlunsplit((parsed.scheme, netloc, parsed.path or "/", query, ""))


def _har_clean_headers(headers):
    if isinstance(headers, dict):
        return {
            str(name): (
                "[REDACTED]" if str(name).strip().lower() in HAR_SENSITIVE_NAMES
                else redact(str(value))
            )
            for name, value in headers.items()
        }
    if isinstance(headers, list):
        cleaned = []
        for header in headers:
            if isinstance(header, dict) and "name" in header:
                item = dict(header)
                if str(item.get("name") or "").strip().lower() in HAR_SENSITIVE_NAMES:
                    item["value"] = "[REDACTED]"
                elif isinstance(item.get("value"), str):
                    item["value"] = redact(item["value"])
                if isinstance(item.get("comment"), str):
                    item["comment"] = redact(item["comment"])
                cleaned.append(item)
            else:
                cleaned.append(header)
        return cleaned
    return headers


def _har_clean_cookies(cookies):
    if isinstance(cookies, list):
        cleaned = []
        for cookie in cookies:
            if isinstance(cookie, dict) and "value" in cookie:
                item = dict(cookie)
                item["value"] = "[REDACTED]"
                cleaned.append(item)
            else:
                cleaned.append(cookie)
        return cleaned
    return cookies


def _har_clean_named_values(rows, *, redact_all: bool):
    if not isinstance(rows, list):
        return rows
    cleaned = []
    for row in rows:
        if isinstance(row, dict) and "name" in row:
            item = dict(row)
            sensitive = str(item.get("name") or "").strip().lower() in HAR_SENSITIVE_NAMES
            if isinstance(item.get("value"), str):
                item["value"] = (
                    "[REDACTED]" if (redact_all or sensitive) else redact(item["value"])
                )
            cleaned.append(item)
        else:
            cleaned.append(row)
    return cleaned


def sanitize_har(har) -> dict:
    """Return a credential-free copy of a HAR document.

    Raises ReportError for anything that is not a HAR-shaped object, so an
    unsanitized capture can never pass through by accident. The input is
    not modified.
    """
    if not isinstance(har, dict):
        raise ReportError("HAR input must be an object.")
    log = har.get("log")
    if not isinstance(log, dict) or not isinstance(log.get("entries"), list):
        raise ReportError("HAR input must contain a log.entries array.")
    cleaned = copy.deepcopy(har)
    for entry in cleaned["log"]["entries"]:
        if not isinstance(entry, dict):
            raise ReportError("Every HAR entry must be an object.")
        if isinstance(entry.get("comment"), str):
            entry["comment"] = redact(entry["comment"])
        request = entry.get("request")
        if isinstance(request, dict):
            if "url" in request:
                request["url"] = _har_safe_url(request.get("url"))
            if "headers" in request:
                request["headers"] = _har_clean_headers(request["headers"])
            if "cookies" in request:
                request["cookies"] = _har_clean_cookies(request["cookies"])
            if "queryString" in request:
                request["queryString"] = _har_clean_named_values(
                    request["queryString"], redact_all=True
                )
            post_data = request.get("postData")
            if isinstance(post_data, dict):
                if isinstance(post_data.get("text"), str):
                    post_data["text"] = redact(post_data["text"])
                if "params" in post_data:
                    post_data["params"] = _har_clean_named_values(
                        post_data["params"], redact_all=False
                    )
                if isinstance(post_data.get("comment"), str):
                    post_data["comment"] = redact(post_data["comment"])
        response = entry.get("response")
        if isinstance(response, dict):
            if "headers" in response:
                response["headers"] = _har_clean_headers(response["headers"])
            if "cookies" in response:
                response["cookies"] = _har_clean_cookies(response["cookies"])
            if "redirectURL" in response:
                response["redirectURL"] = _har_safe_url(response.get("redirectURL"))
            content = response.get("content")
            if isinstance(content, dict) and isinstance(content.get("text"), str):
                content["text"] = redact(content["text"])
    return cleaned


def render_retraction_appendix(retractions) -> str:
    """Render retained retractions: withdrawn findings are never silently dropped.

    Each item must name the finding and the disproving evidence. The
    original signal, why it looked valid, and the date default to
    "Not recorded" when absent.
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
            f"### Retracted: {required(item, 'name')}",
            "",
            f"- **Original signal:** {item.get('original_signal') or 'Not recorded'}",
            f"- **Disproving evidence:** {required(item, 'disproving_evidence')}",
            f"- **Why it looked valid:** {item.get('why_it_looked_valid') or 'Not recorded'}",
            f"- **Retraction date:** {item.get('date') or 'Not recorded'}",
            "",
        ]
    return "\n".join(lines)
