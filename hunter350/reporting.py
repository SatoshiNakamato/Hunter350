"""Evidence-first finding validation, explicit chain verification, and manual report rendering."""
from __future__ import annotations

import json
import re
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

SECRET_HEADER = re.compile(r"(?im)^([ \t]*(?:authorization|proxy-authorization|cookie|set-cookie|x-api-key)[ \t]*:)[^\r\n]*$")
AUTH_INLINE = re.compile(r"(?i)\b(?:proxy-)?authorization\s*:\s*(?:bearer|basic)\s+[^\s,;]+")
COOKIE_INLINE = re.compile(r"(?i)\b(?:set-cookie|cookie)\s*:\s*[^\r\n]+")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
JSON_SECRET = re.compile(
    r"""(?i)(["']?(?:access_token|refresh_token|api[_-]?key|password|client_secret|secret|authorization|cookie)["']?\s*:\s*)(["'])(.*?)\2"""
)
TOKEN = re.compile(
    r"""(?i)(\b(?:access_token|refresh_token|api[_-]?key|password|client_secret|secret)\b\s*[=:]\s*)(?!["'])([^\s&,;}]+)"""
)
KEY_PREFIX = re.compile(
    r"(?i)\b(?:sk_live_|rk_live_|sk-|gh[pousr]_|github_pat_|xox[baprs]-|AKIA|ASIA)[A-Za-z0-9_\-]{8,}\b"
)
JWT = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
URL_QUERY_VALUE = re.compile(r"([?&#][A-Za-z][A-Za-z0-9_.~-]{0,63}=)[^&#\s]+")


class ReportError(ValueError):
    pass


def required(obj, key):
    value = obj.get(key)
    if not isinstance(value, str) or not value.strip():
        raise ReportError(f"Missing required field: {key}")
    return value.strip()


def https_url(value, field):
    try:
        parsed = urlsplit(str(value or ""))
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise ReportError(f"{field} must be a valid HTTPS URL.") from exc
    if (parsed.scheme.lower() != "https" or not parsed.hostname
            or parsed.username is not None or parsed.password is not None
            or "@" in parsed.netloc or port not in (None, 443)):
        raise ReportError(f"{field} must be an HTTPS URL without credentials or a nonstandard port.")
    host = parsed.hostname
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    netloc = host + (f":{port}" if port is not None else "")
    # Query and fragment values can contain credentials, session tokens, or PII.
    return urlunsplit(("https", netloc, parsed.path or "/", "", ""))


def _code_fence(value: str) -> str:
    """Choose a fence longer than any tilde run in untrusted evidence."""
    runs = [len(match.group(0)) for match in re.finditer(r"~+", value)]
    return "~" * max(4, max(runs, default=0) + 1)


def _clean(value: object) -> str:
    return redact(str(value or ""))

def redact(text):
    """Redact credentials and URL parameter values before any truncation."""
    value = str(text or "")
    value = SECRET_HEADER.sub(r"\1 [REDACTED]", value)
    value = AUTH_INLINE.sub(lambda match: match.group(0).split(":", 1)[0] + ": [REDACTED]", value)
    value = COOKIE_INLINE.sub(lambda match: match.group(0).split(":", 1)[0] + ": [REDACTED]", value)
    value = JSON_SECRET.sub(lambda match: match.group(1) + match.group(2) + "[REDACTED]" + match.group(2), value)
    value = TOKEN.sub(r"\1[REDACTED]", value)
    value = BEARER.sub("Bearer [REDACTED]", value)
    value = KEY_PREFIX.sub("[REDACTED]", value)
    value = JWT.sub("[REDACTED]", value)
    return URL_QUERY_VALUE.sub(r"\1[REDACTED]", value)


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

    lines += ["## Manual HackerOne submission checklist", "",
        "- Re-open the current program policy and verify every asset is in scope.",
        "- Confirm testing used researcher-controlled accounts/resources and synthetic data.",
        "- Verify every PoC step and evidence item; remove sensitive information.",
        "- Compare demonstrated impact with the program severity rubric; severity is an evidence-based assessment, not a guaranteed HackerOne rating.",
        "- Duplicate status does not suppress an otherwise validated finding in Hunter350; HackerOne may still independently decide report eligibility.",
        "- Submit manually only after your review.", "",
        "**Hunter-350 has no report-submission action and will not submit to HackerOne.**"]
    return "\n".join(lines)


def build_report(path):
    return render_report(load_case(path))
