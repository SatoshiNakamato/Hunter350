"""Evidence-first finding validation, chaining, and manual report rendering."""
from __future__ import annotations
import json
import re
from pathlib import Path
from urllib.parse import urlparse

SECRET_HEADER = re.compile(r"(?im)^(authorization|proxy-authorization|cookie|set-cookie|x-api-key)\s*:\s*.*$")
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*")
TOKEN = re.compile(r"(?i)(access_token|refresh_token|api[_-]?key|password|client_secret)(\s*[=:]\s*)[^\s&,;]+")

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
        if f.get("scope_authorized") is not True or f.get("non_destructive") is not True:
            raise ReportError(f"{fid}: authorized scope and non-destructive testing must be true.")
        if f.get("impact_demonstrated") is not True:
            raise ReportError(f"{fid}: demonstrated impact is required; speculation cannot be marked confirmed.")
        for key in ("reproduction_steps", "impact", "evidence"):
            if not isinstance(f.get(key), list) or not f[key]:
                raise ReportError(f"{fid}: {key} must be a non-empty array.")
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
        "> Evidence is researcher-provided. Severity is not independently certified by Hunter-350. Recheck scope, policy, and evidence before submission.", ""
    ]
    by_id = {f["id"]: f for f in findings}
    for f in findings:
        lines += [f"## {f['id']} — {f['title']}", "",
            f"- **Category:** {f['category']}", f"- **Severity claimed:** {f['severity']}",
            f"- **Affected URL:** [{f['target_url']}]({f['target_url']})",
            f"- **Program scope/policy:** [{f['scope_url']}]({f['scope_url']})",
            f"- **Observed:** {f['observed_at']}", "",
            "### Technical details", f["description"], "",
            "### Reproduction / PoC steps"]
        lines += [f"{i}. {step}" for i, step in enumerate(f["reproduction_steps"], 1)]
        lines += ["", "### Demonstrated impact"] + [f"- {x}" for x in f["impact"]]
        lines += ["", "### Evidence (credentials redacted)"]
        for ev in f["evidence"]:
            lines += [f"**{ev['label']}**", "", "~~~~text", redact(ev["content"]), "~~~~", ""]
        lines += ["### Severity rationale", f.get("severity_rationale", "Not supplied; do not infer severity from the label."), "",
                   "### Remediation", f.get("remediation", "Not supplied."), "",
                   "### Limitations", f.get("limitations", "Not supplied."), ""]
        if f.get("related_ids"):
            lines += ["### Related findings / vulnerability chain"]
            for rid in f["related_ids"]:
                lines.append(f"- **{rid} — {by_id[rid]['title']}**: {f.get('chain_explanation', 'Relationship supplied for review; independently verify the end-to-end chain.')}")
            lines.append("")
        if f.get("references"):
            lines += ["### Supporting links"] + [f"- [{r.get('title') or r['url']}]({r['url']})" for r in f["references"]] + [""]
        lines += ["---", ""]
    if len(findings) > 1:
        lines += ["## Combined chain assessment", "",
            str(case.get("chain_assessment") or "Explain prerequisites, dependencies, end-to-end reproduction, and impact demonstrated. Combined severity is never inferred automatically."), "",
            "**Linking bugs does not by itself prove exploitability or justify severity escalation.**", ""]
    lines += ["## Manual HackerOne submission checklist", "",
        "- Re-open the current program policy and verify every asset is in scope.",
        "- Confirm testing used researcher-controlled accounts/resources and synthetic data.",
        "- Verify every PoC step and evidence item; remove sensitive information.",
        "- Compare demonstrated impact with the program severity rubric.",
        "- Check public disclosures and your own report history; private duplicates cannot be ruled out.",
        "- Submit manually only after your review.", "",
        "**Hunter-350 has no report-submission action and will not submit to HackerOne.**"]
    return "\n".join(lines)

def build_report(path):
    return render_report(load_case(path))
