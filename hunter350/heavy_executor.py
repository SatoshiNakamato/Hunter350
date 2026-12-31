"""Encrypted, bounded GitHub Actions offload for Nuclei."""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit
from urllib.request import HTTPRedirectHandler

from cryptography.fernet import Fernet, InvalidToken

from .safe_http import safe_https_opener

API = "https://api.github.com"
REPO = "SatoshiNakamato/Hunter350"
WORKFLOW = "heavy-nuclei.yml"
PREFIX = "hunter350-heavy-"
MAX_TARGETS = 5
MAX_REQUEST_BYTES = 65000
MAX_REQUEST_FILE_BYTES = 48000
MAX_REQUEST_JSON_BYTES = 35500
MAX_API_RESPONSE_BYTES = 4 * 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * 1024 * 1024
MAX_RESULT_BYTES = 8 * 1024 * 1024
_API_TIMEOUT_SECONDS = 30
_ARTIFACT_REDIRECT_HOST_SUFFIX = ".blob.core.windows.net"
_REDIRECT_STATUS_CODES = {301, 302, 303, 307, 308}
SENSITIVE_QUERY_NAME = re.compile(
    r"(?:token|secret|password|passwd|authorization|auth|session|api[_-]?key|"
    r"credential|signature|access[_-]?key|reset[_-]?code|verification[_-]?code)",
    re.IGNORECASE,
)


class HeavyExecutorError(RuntimeError):
    """Safe heavy-executor boundary error."""

def _result_key():
    key=os.getenv("HUNTER350_HEAVY_RESULT_KEY","").strip().encode()
    if not key:
        raise HeavyExecutorError("Heavy result encryption key is not configured.")
    try: Fernet(key)
    except (ValueError,TypeError): raise HeavyExecutorError("Heavy result encryption key is invalid.") from None
    return key

def _credentials():
    token=os.getenv("HUNTER350_GITHUB_TOKEN","").strip()
    if not token:
        raise HeavyExecutorError("GitHub heavy executor token is not configured.")
    return token,_result_key()


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _validated_artifact_redirect_url(url):
    if (
        not isinstance(url, str)
        or not url
        or "\\" in url
        or any(ord(char) <= 32 or ord(char) == 127 for char in url)
    ):
        raise HeavyExecutorError("GitHub artifact redirect destination is not allowlisted.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
        username = parsed.username
        password = parsed.password
        fragment = parsed.fragment
        host = (parsed.hostname or "").lower().rstrip(".")
    except ValueError:
        # urlsplit itself raises on malformed bracketed hosts; every parse
        # must fail closed as a sanitized HeavyExecutorError, never leak a
        # raw ValueError (with server-supplied text) through _api.
        raise HeavyExecutorError("GitHub artifact redirect destination is not allowlisted.") from None
    if (
        parsed.scheme.lower() != "https"
        or not host.endswith(_ARTIFACT_REDIRECT_HOST_SUFFIX)
        or username is not None
        or password is not None
        or fragment
        or port not in (None, 443)
    ):
        raise HeavyExecutorError("GitHub artifact redirect destination is not allowlisted.")
    return url


def _open_github_api(req, *, binary):
    opener = safe_https_opener(req.full_url, _NoRedirect())
    try:
        return opener.open(req, timeout=_API_TIMEOUT_SECONDS)
    except urllib.error.HTTPError as exc:
        location = exc.headers.get("Location") if exc.headers else None
        if (
            not binary
            or req.get_method() != "GET"
            or exc.code not in _REDIRECT_STATUS_CODES
            or not location
        ):
            raise
        try:
            exc.close()
        except Exception:  # noqa: BLE001 - redirect response body is not used
            pass
        redirect_url = _validated_artifact_redirect_url(str(location).strip())
        # Never forward GitHub credentials or API-version headers to the
        # short-lived signed blob URL. Each hop is separately DNS-pinned by
        # safe_https_opener, and only one artifact redirect is followed.
        redirect_req = urllib.request.Request(
            redirect_url,
            headers={
                "Accept": "application/zip",
                "User-Agent": "Hunter350-heavy-executor",
            },
            method="GET",
        )
        redirect_opener = safe_https_opener(redirect_url, _NoRedirect())
        return redirect_opener.open(redirect_req, timeout=_API_TIMEOUT_SECONDS)


def _api(method,path,token,payload=None,binary=False):
    body=json.dumps(payload).encode() if payload is not None else None
    req=urllib.request.Request(API+path,data=body,method=method,headers={
        "Accept":"application/vnd.github+json","Authorization":f"Bearer {token}",
        "X-GitHub-Api-Version":"2022-11-28",
        **({"Content-Type":"application/json"} if body is not None else {})})
    try:
        with _open_github_api(req, binary=binary) as response:
            limit = MAX_ARTIFACT_BYTES if binary else MAX_API_RESPONSE_BYTES
            data = response.read(limit + 1)
            if len(data) > limit:
                raise HeavyExecutorError("GitHub API response exceeds the safe size limit.")
            return data if binary else (json.loads(data) if data else {})
    except HeavyExecutorError:
        raise
    except urllib.error.HTTPError as exc:
        raise HeavyExecutorError(f"GitHub API request failed (HTTP {exc.code}).") from None
    except (urllib.error.URLError,TimeoutError,OSError) as exc:
        raise HeavyExecutorError(f"GitHub API connection failed ({type(exc).__name__}).") from None

def _validated_target(row):
    if not isinstance(row, dict) or set(row) != {"url", "scope_reference"}:
        raise HeavyExecutorError("Malformed scoped target record.")
    url, scope = row.get("url"), row.get("scope_reference")
    if not isinstance(url, str) or not isinstance(scope, str) or not scope.strip():
        raise HeavyExecutorError("Invalid scoped target record.")
    if len(url) > 2048 or len(scope) > 256:
        raise HeavyExecutorError("Scoped target record exceeds the safe size limit.")
    try:
        parsed = urlsplit(url)
        port = parsed.port
    except ValueError:
        raise HeavyExecutorError("Invalid scoped target URL.") from None
    sensitive_query = any(
        SENSITIVE_QUERY_NAME.search(name)
        for name, _value in parse_qsl(parsed.query, keep_blank_values=True)
    )
    if (
        parsed.scheme.lower() not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or port == 0
        or parsed.fragment
        or sensitive_query
    ):
        raise HeavyExecutorError("Scoped target URL contains unsafe or sensitive URL data.")
    return {"url": url, "scope_reference": scope.strip()}


def _bounded_integer(value, name, minimum, maximum):
    if isinstance(value, bool) or not isinstance(value, int) or not minimum <= value <= maximum:
        raise HeavyExecutorError(f"Invalid {name}.")
    return value


def dispatch_nuclei_job(handle,targets,*,start_offset,target_digest,scan_digest,max_targets=MAX_TARGETS,attempt=0):
    token,key=_credentials()
    if not re.fullmatch(r"[A-Za-z0-9_-]{1,120}",str(handle or "")): raise HeavyExecutorError("Invalid program handle.")
    start_offset = _bounded_integer(start_offset, "start offset", 0, 10_000_000)
    attempt = _bounded_integer(attempt, "attempt", 0, 1_000_000)
    max_targets = _bounded_integer(max_targets, "maximum target count", 1, MAX_TARGETS)
    if not isinstance(target_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", target_digest):
        raise HeavyExecutorError("Invalid target inventory digest.")
    if not isinstance(scan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", scan_digest):
        raise HeavyExecutorError("Invalid scan digest.")
    if not isinstance(targets,list) or len(targets)>200: raise HeavyExecutorError("Target inventory exceeds dispatch bound.")
    clean = [_validated_target(row) for row in targets]
    request_id=hashlib.sha256(f"{handle}|{scan_digest}|{start_offset}|{attempt}".encode()).hexdigest()[:32]
    existing=_api("GET",f"/repos/{REPO}/actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&per_page=100",token).get("workflow_runs",[])
    if any(row.get("display_title")==f"Heavy Nuclei {request_id}" for row in existing):
        return request_id
    # GitHub concurrency groups keep one running and one pending run. Avoid
    # dispatching another request while either slot is occupied, so a newer
    # pending workflow cannot replace an earlier queued scan.
    if any(row.get("status") in {"queued", "in_progress"} for row in existing):
        return ""
    request={"schema":1,"request_id":request_id,"handle":handle,"targets":clean,
        "start_offset":start_offset,"target_digest":target_digest,
        "scan_digest":scan_digest,"max_targets":max_targets,"attempt":attempt,
        "created_at":int(time.time())}
    clear_request = json.dumps(request, separators=(",", ":"), sort_keys=True).encode()
    if len(clear_request) > MAX_REQUEST_JSON_BYTES:
        raise HeavyExecutorError("Dispatch request exceeds the safe size limit.")
    encrypted_request = Fernet(key).encrypt(clear_request)
    encoded = base64.urlsafe_b64encode(encrypted_request).decode()
    if len(encoded) > MAX_REQUEST_BYTES:
        raise HeavyExecutorError("Encrypted dispatch payload exceeds the safe size limit.")
    _api("POST",f"/repos/{REPO}/actions/workflows/{WORKFLOW}/dispatches",token,
         {"ref":"main","inputs":{"request_id":request_id,"request_b64":encoded}})
    return request_id

def poll_nuclei_job(request_id):
    if not re.fullmatch(r"[0-9a-f]{32}",str(request_id or "")): raise HeavyExecutorError("Invalid heavy-job identifier.")
    token,key=_credentials()
    runs=_api("GET",f"/repos/{REPO}/actions/workflows/{WORKFLOW}/runs?event=workflow_dispatch&per_page=30",token).get("workflow_runs",[])
    title=f"Heavy Nuclei {request_id}"
    run=next((r for r in runs if r.get("display_title")==title),None)
    if run is None: return {"status":"QUEUED","request_id":request_id}
    if run.get("status")!="completed": return {"status":"RUNNING","request_id":request_id,"run_id":int(run["id"])}
    if run.get("conclusion")!="success": return {"status":"FAILED","request_id":request_id,"run_id":int(run["id"]),"conclusion":str(run.get("conclusion") or "")[:40]}
    arts=_api("GET",f"/repos/{REPO}/actions/runs/{int(run['id'])}/artifacts?per_page=30",token).get("artifacts",[])
    art=next((a for a in arts if a.get("name")==PREFIX+request_id and not a.get("expired")),None)
    if art is None:
        expired=any(a.get("name")==PREFIX+request_id and a.get("expired") for a in arts)
        return {"status":"EXPIRED" if expired else "RESULT_NOT_READY","request_id":request_id,"run_id":int(run["id"])}
    archive=_api("GET",f"/repos/{REPO}/actions/artifacts/{int(art['id'])}/zip",token,binary=True)
    try:
        if not isinstance(archive, bytes) or len(archive) > MAX_ARTIFACT_BYTES:
            raise HeavyExecutorError("Encrypted result artifact exceeds the safe size limit.")
        with zipfile.ZipFile(io.BytesIO(archive)) as z:
            entries = z.infolist()
            if len(entries) != 1 or entries[0].filename != "result.enc":
                raise HeavyExecutorError("Encrypted result artifact is malformed.")
            info = entries[0]
            if (
                info.file_size <= 0 or info.file_size > MAX_RESULT_BYTES
                or info.compress_size <= 0
                or info.file_size > info.compress_size * 100
            ):
                raise HeavyExecutorError("Encrypted result artifact exceeds safe expansion limits.")
            encrypted = z.read(info)
            clear=Fernet(key).decrypt(encrypted)
        if len(clear) > MAX_RESULT_BYTES:
            raise HeavyExecutorError("Decrypted result exceeds the safe size limit.")
        result=json.loads(clear)
    except (InvalidToken,ValueError,KeyError,zipfile.BadZipFile):
        raise HeavyExecutorError("Encrypted result verification failed.") from None
    if not isinstance(result,dict) or result.get("request_id")!=request_id or result.get("schema")!=1:
        raise HeavyExecutorError("Decrypted result identity does not match job.")
    return {"status":"COMPLETED","request_id":request_id,"run_id":int(run["id"]),"result":result}

def execute_nuclei_request(request_path):
    if os.getenv("HUNTER350_NUCLEI_ENABLED", "false").strip().lower() not in {
        "1", "true", "yes", "on",
    }:
        raise HeavyExecutorError("Nuclei is disabled by configuration.")
    request_file = Path(request_path)
    try:
        if request_file.stat().st_size > MAX_REQUEST_FILE_BYTES:
            raise HeavyExecutorError("Heavy-job request exceeds the safe size limit.")
        encrypted_request = request_file.read_bytes()
        clear_request = Fernet(_result_key()).decrypt(encrypted_request)
        if len(clear_request) > MAX_REQUEST_JSON_BYTES:
            raise HeavyExecutorError("Decrypted heavy-job request exceeds the safe size limit.")
        request=json.loads(clear_request)
    except (OSError, UnicodeError, json.JSONDecodeError, InvalidToken):
        raise HeavyExecutorError("Heavy-job request is unreadable, malformed or unauthenticated.") from None
    required = {
        "schema", "request_id", "handle", "targets", "start_offset",
        "target_digest", "scan_digest", "max_targets", "attempt", "created_at",
    }
    if not isinstance(request,dict) or set(request) != required or request.get("schema") != 1:
        raise HeavyExecutorError("Heavy-job request is invalid.")
    handle=request.get("handle")
    if not isinstance(handle, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,120}",handle):
        raise HeavyExecutorError("Program handle is invalid.")
    start_offset = _bounded_integer(request.get("start_offset"), "start offset", 0, 10_000_000)
    attempt = _bounded_integer(request.get("attempt"), "attempt", 0, 1_000_000)
    max_targets = _bounded_integer(request.get("max_targets"), "maximum target count", 1, MAX_TARGETS)
    _bounded_integer(
        request.get("created_at"), "creation timestamp",
        max(1, int(time.time()) - 86_400), int(time.time()) + 300,
    )
    target_digest = request.get("target_digest")
    scan_digest = request.get("scan_digest")
    if not isinstance(target_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", target_digest):
        raise HeavyExecutorError("Target inventory digest is invalid.")
    if not isinstance(scan_digest, str) or not re.fullmatch(r"[0-9a-f]{64}", scan_digest):
        raise HeavyExecutorError("Scan digest is invalid.")
    request_id = request.get("request_id")
    expected_id = hashlib.sha256(
        f"{handle}|{scan_digest}|{start_offset}|{attempt}".encode()
    ).hexdigest()[:32]
    if not isinstance(request_id, str) or request_id != expected_id:
        raise HeavyExecutorError("Heavy-job request identity does not match its contents.")
    targets=request.get("targets")
    if not isinstance(targets,list) or len(targets)>200:
        raise HeavyExecutorError("Target inventory is invalid.")
    targets = [_validated_target(row) for row in targets]
    from .nuclei_runner import (
        nuclei_template_fingerprint,
        run_nuclei_batch,
    )
    from .policy import activity_policy_allows
    from .program_library import fetch_program_details
    program=fetch_program_details(handle)
    if not isinstance(program, dict):
        raise HeavyExecutorError("Current program policy and scope could not be loaded.")
    template_digest=""
    if program.get("handle")!=handle or program.get("research_eligible") is not True or not activity_policy_allows(str(program.get("policy") or ""),activity="active_validation"):
        outcome={"status":"BLOCKED_POLICY","results":[],"checks_run":0,"candidate_endpoints":len(targets),"processed_endpoints":0,"next_offset":start_offset,"coverage_complete":False}
    else:
        template_state=nuclei_template_fingerprint()
        template_digest=str(template_state.get("digest") or "")
        outcome=run_nuclei_batch(program,targets,start_offset=start_offset,
            # run_nuclei_batch re-filters the current scope inventory. Its own safe-target
            # count is authoritative for pagination, so do not compare it with the
            # pre-filter candidate digest supplied by Northflank.
            cursor_digest="",
            max_targets=max_targets,
            template_fingerprint=template_state)
    key=_result_key()
    result={"schema":1,"request_id":request["request_id"],"handle":handle,
            "scan_digest":scan_digest,"template_digest":template_digest,"outcome":outcome}
    Path("result.enc").write_bytes(Fernet(key).encrypt(json.dumps(result,separators=(",",":"),sort_keys=True).encode()))
    print("Heavy Nuclei job finished; encrypted result package created.",flush=True)
    return 0
