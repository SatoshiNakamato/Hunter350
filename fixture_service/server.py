"""Isolated Hunter350 fixture protocol/conformance service.

This service never connects to a bounty target. It accepts bounded protocol
requests and returns clearly labelled synthetic fixture observations so the
worker's request binding, typed-contract handling, and fixture-only separation
can be checked. It is NOT a live vulnerability scanner or a source of production
vulnerability evidence.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any
from urllib.parse import urlsplit

from hunter350.class_proof_contracts import (
    CONTRACTS,
    MUST_FALSE,
    MUST_TRUE,
    validate_class_proof,
)

CLASS_PROFILES = {
    "sql_injection": "sql_true_false_differential",
    "nosql_injection": "nosql_operator_differential",
    "xxe": "xxe_synthetic_entity_callback",
    "path_traversal": "path_synthetic_boundary",
    "command_injection": "command_fixed_marker",
    "dom_xss": "dom_xss_source_sink",
    "race_condition": "race_synthetic_invariant",
    "request_smuggling": "http_parser_differential",
    "cache_poisoning": "cache_unique_key_isolation",
    "cache_deception": "cache_synthetic_private_resource",
    "file_handling": "file_synthetic_upload_retrieval",
    "business_logic": "business_logic_synthetic_invariant",
    "authentication": "authentication_owned_session_boundary",
    "api_exposure": "api_exposure_synthetic_resource",
    "injection": "injection_benign_fixture_differential",
    "template_injection": "template_injection_inert_arithmetic",
    "authorization": "authorization_two_owned_accounts",
    "idor": "idor_two_owned_accounts",
    "jwt": "jwt_owned_token_validation",
    "oauth": "oauth_owned_client_state_redirect",
    "privilege_escalation": "privilege_two_owned_roles",
    "information_disclosure": "disclosure_synthetic_secret",
    "prototype_pollution": "prototype_pollution_isolated_marker",
    "deserialization": "deserialization_inert_type_marker",
    "websocket": "websocket_owned_account_boundary",
    "csrf": "csrf_owned_session_fixture",
    "http_host_header": "host_header_owned_sink",
    "clickjacking": "clickjacking_framing_fixture",
}
MAX_BODY = 32768
MAX_REQUESTS_PER_MINUTE = 60
_MAX_FIELD_LEN = 256
_MAX_URL_LEN = 512
_SAFE_CORRELATION_RE = re.compile(r"^[A-Za-z0-9._:-]{8,128}$")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]+")
_RATE: dict[str, list[float]] = {}
_RATE_LOCK = threading.Lock()
_CONCURRENCY_SEM = threading.BoundedSemaphore(8)


def _sha(value: str) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()


def _valid_https_url(value: str, *, allow_query: bool = True) -> bool:
    if not value or len(value) > _MAX_URL_LEN:
        return False
    try:
        parsed = urlsplit(value)
        port = parsed.port
    except ValueError:
        return False
    return bool(
        parsed.scheme == "https"
        and parsed.hostname
        and "@" not in parsed.netloc
        and not parsed.username
        and not parsed.password
        and port in (None, 443)
        and not parsed.fragment
        and (allow_query or not parsed.query)
    )


def _synthetic_proof(kind: str, fixture_id: str, correlation_id: str,
                     scope_reference: str) -> dict[str, Any]:
    """Create typed, explicitly synthetic observations for protocol conformance."""
    contract = CONTRACTS.get(kind)
    if not contract:
        raise ValueError("class_has_no_typed_contract")
    proof: dict[str, Any] = {}
    for field, types in contract.items():
        if types == (bool,):
            proof[field] = False
        elif types == (int,):
            proof[field] = 2 if field in {"callback_event_count", "independent_token_matches",
                                          "target_request_count", "concurrency_level", "repetitions"} else 1
        elif types == (list,):
            proof[field] = [200, 200]
        elif types == (str,):
            if field == "fixture_id":
                value = fixture_id
            elif field == "execution_origin":
                value = "https://fixture.invalid"
            elif field == "callback_host":
                value = "callback.fixture.invalid"
            elif field == "redirector_scope_reference":
                value = scope_reference
            elif field == "controlled_url_sink":
                value = "https://sink.fixture.invalid/"
            elif field.endswith("_sha256"):
                value = _sha("hunter350-synthetic:" + kind + ":" + field + ":" + correlation_id)
            elif field == "source_to_sink_trace":
                value = "synthetic-source -> synthetic-sink (conformance only)"
            elif field == "front_parser_observation":
                value = "synthetic-front-parser: request boundary A"
            elif field == "back_parser_observation":
                value = "synthetic-back-parser: request boundary B"
            elif field == "response_provenance":
                value = "hunter350-fixture-service:synthesized-observation"
            else:
                value = "synthetic-" + kind + "-" + field
            proof[field] = value
        else:
            raise ValueError("unsupported_contract_type")

    for field in MUST_TRUE.get(kind, ()):
        proof[field] = True
    for field in MUST_FALSE.get(kind, ()):
        proof[field] = False

    # Keep class-specific digest relationships deterministic and valid.
    for left, right in (
        ("baseline_sha256", "canary_sha256"),
        ("true_case_sha256", "false_case_sha256"),
        ("precondition_state_sha256", "postcondition_state_sha256"),
    ):
        if left in proof and right in proof and proof[left] == proof[right]:
            proof[right] = _sha(proof[right] + ":different")
    proof["fixture_id"] = fixture_id
    gate = validate_class_proof(kind, proof)
    if not gate.get("qualified"):
        raise ValueError("synthetic_contract_conformance_failed:" + str(gate.get("status")))
    return proof


def _json_bytes(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


class FixtureHandler(BaseHTTPRequestHandler):
    server_version = "Hunter350Fixture/1.0"
    sys_version = ""

    def setup(self) -> None:
        super().setup()
        # Bound slow-client header/body reads so a stalled connection cannot
        # hold a handler thread indefinitely.
        self.connection.settimeout(10)
        self._deadline = time.monotonic() + 15.0

    def log_message(self, fmt: str, *args: Any) -> None:
        # Avoid logging request bodies, target URLs, or scope details; sanitize control chars.
        message = _CONTROL_CHARS_RE.sub(" ", fmt % args)[:300]
        print("fixture_http " + message)

    def _send(self, status: int, payload: dict[str, Any]) -> None:
        body = _json_bytes(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        expected = os.getenv("HUNTER350_FIXTURE_SECRET", "").strip()
        if not expected:
            return True
        supplied = self.headers.get("X-Hunter350-Fixture-Secret", "").strip()
        if not supplied:
            auth = self.headers.get("Authorization", "").strip()
            if auth.lower().startswith("bearer "):
                supplied = auth[7:].strip()
        return bool(supplied) and hmac.compare_digest(supplied, expected)

    def _rate_limited(self) -> bool:
        now = time.time()
        address = self.client_address[0] if self.client_address else "unknown"
        if os.getenv("HUNTER350_FIXTURE_TRUST_PROXY", "").strip().lower() == "true":
            forwarded = str(self.headers.get("X-Forwarded-For") or "").split(",")[-1].strip()
            if forwarded:
                address = forwarded[:64]
        with _RATE_LOCK:
            recent = [stamp for stamp in _RATE.get(address, []) if now - stamp < 60]
            if len(recent) >= MAX_REQUESTS_PER_MINUTE:
                _RATE[address] = recent
                return True
            recent.append(now)
            _RATE[address] = recent
            if len(_RATE) > 2048:
                expired = [key for key, stamps in _RATE.items() if not stamps or now - stamps[-1] >= 60]
                for key in expired:
                    _RATE.pop(key, None)
                if len(_RATE) > 2048:
                    oldest = sorted(_RATE.items(), key=lambda item: item[1][-1] if item[1] else 0.0)
                    for key, _ in oldest[:len(_RATE) - 1536]:
                        _RATE.pop(key, None)
        return False

    def do_GET(self) -> None:
        if self.path in {"/", "/healthz"}:
            self._send(200, {
                "status": "ok",
                "service": "hunter350-approved-fixture-conformance",
                "class_profiles": len(CLASS_PROFILES),
                "protocols": ["hunter350.approved-fixture.v1",
                              "hunter350.approved-chain-edge.v1"],
                "outbound_target_requests": 0,
                "evidence_mode": "SYNTHETIC_FIXTURE_ONLY",
            })
            return
        self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:
        if self.path not in {"/hunter350/validate", "/hunter350/chain-edge"}:
            self._send(404, {"error": "not_found"})
            return
        if not _CONCURRENCY_SEM.acquire(timeout=2):
            self._send(503, {"error": "server_busy"})
            return
        try:
            if not self._authorized():
                self._send(401, {"error": "unauthorized"})
                return
            if self._rate_limited():
                self._send(429, {"error": "rate_limited"})
                return
            if self.headers.get("Transfer-Encoding"):
                self._send(400, {"error": "transfer_encoding_rejected"})
                return
            length_headers = self.headers.get_all("Content-Length") or []
            if len(length_headers) != 1 or not length_headers[0].strip().isdigit():
                self._send(400, {"error": "invalid_content_length"})
                return
            length = int(length_headers[0].strip())
            if length < 2 or length > MAX_BODY:
                self._send(413, {"error": "request_size_rejected"})
                return
            if "application/json" not in self.headers.get("Content-Type", "").lower():
                self._send(415, {"error": "application_json_required"})
                return
            header_corr = str(self.headers.get("X-Hunter350-Correlation") or "").strip()
            if header_corr and not _SAFE_CORRELATION_RE.fullmatch(header_corr):
                self._send(400, {"error": "invalid_correlation_header"})
                return
            raw_body = self.rfile.read(length)
            if time.monotonic() > self._deadline:
                self._send(408, {"error": "request_timeout"})
                return
            try:
                payload = json.loads(raw_body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                self._send(400, {"error": "invalid_json"})
                return
            if not isinstance(payload, dict):
                self._send(400, {"error": "json_object_required"})
                return
            if header_corr and str(payload.get("correlation_id") or "").strip() != header_corr:
                self._send(400, {"error": "correlation_mismatch"})
                return
            try:
                if self.path == "/hunter350/validate":
                    result = self._class_response(payload)
                else:
                    result = self._chain_response(payload)
            except ValueError as exc:
                self._send(400, {"error": str(exc)[:160]})
                return
            encoded = _json_bytes(result)
            if len(encoded) > MAX_BODY:
                self._send(413, {"error": "response_size_exceeded"})
                return
            self._send(200, result)
        finally:
            _CONCURRENCY_SEM.release()

    @staticmethod
    def _class_response(payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("protocol") != "hunter350.approved-fixture.v1":
            raise ValueError("unsupported_protocol")
        kind = str(payload.get("class") or "").strip().lower()
        fixture_id = str(payload.get("fixture_id") or "").strip()
        correlation_id = str(payload.get("correlation_id") or "").strip()
        handle = str(payload.get("program_handle") or "").strip()
        scope_reference = str(payload.get("scope_reference") or "").strip()
        target_url = str(payload.get("target_url") or "").strip()
        fixture_url = str(payload.get("fixture_url") or "").strip()
        if kind not in CLASS_PROFILES or payload.get("case_profile") != CLASS_PROFILES[kind]:
            raise ValueError("class_or_case_profile_not_supported")
        if not all((fixture_id, correlation_id, handle, scope_reference, target_url, fixture_url)):
            raise ValueError("request_binding_incomplete")
        if (
            len(fixture_id) > _MAX_FIELD_LEN
            or len(handle) > _MAX_FIELD_LEN
            or len(scope_reference) > _MAX_FIELD_LEN
            or not _SAFE_CORRELATION_RE.fullmatch(correlation_id)
        ):
            raise ValueError("request_field_invalid")
        if not _valid_https_url(target_url, allow_query=True):
            raise ValueError("subject_target_url_invalid")
        if not _valid_https_url(fixture_url, allow_query=False):
            raise ValueError("fixture_url_invalid")
        safety = payload.get("safety")
        required_safety = ("synthetic_data_only", "no_third_party_data", "no_host_file_access",
                           "no_internal_network_access", "no_real_transactions",
                           "no_shared_production_cache", "no_arbitrary_commands")
        if not isinstance(safety, dict) or any(safety.get(key) is not True for key in required_safety):
            raise ValueError("safety_constraints_missing")
        if (kind in {"race_condition", "business_logic", "cache_poisoning", "cache_deception"}
                and safety.get("reset_required") is not True):
            raise ValueError("reset_requirement_missing")
        proof = _synthetic_proof(kind, fixture_id, correlation_id, scope_reference)
        artifact = (
            "SYNTHETIC FIXTURE CONFORMANCE ONLY\n"
            "This response was generated by the Hunter350 fixture protocol service.\n"
            "No request was sent to target_url. No production application was tested.\n"
            f"class={kind}; case_profile={CLASS_PROFILES[kind]}; fixture_id={fixture_id}; "
            f"correlation_id={correlation_id};"
        )
        evidence = {
            "fixture_only": True,
            "synthetic_fixture_conformance": True,
            "production_target_tested": False,
            "outbound_target_requests": 0,
            "reproducible": True,
            "evidence_artifact": artifact,
            "impact": "Protocol and typed-proof contract conformance in an isolated synthetic fixture only; no production impact demonstrated.",
        }
        package = {
            "proof_adapter": "approved_class_fixture.v1",
            "program": handle,
            "target": fixture_url,
            "scope_reference": scope_reference,
            "validator": kind,
            "class_proof": proof,
            "evidence": dict(evidence),
            "evidence_artifact": artifact,
            "fixture_only": True,
            "proof_origin": "APPROVED_FIXTURE_ONLY",
        }
        return {
            "protocol": "hunter350.approved-fixture.v1",
            "correlation_id": correlation_id,
            "fixture_id": fixture_id,
            "class": kind,
            "program_handle": handle,
            "scope_reference": scope_reference,
            "fixture_url": fixture_url,
            "target_url": target_url,
            "class_proof": proof,
            "evidence": evidence,
            "evidence_package": package,
            "fixture_only": True,
            "proof_origin": "APPROVED_FIXTURE_ONLY",
            "synthetic_fixture_conformance": True,
        }

    @staticmethod
    def _chain_response(payload: dict[str, Any]) -> dict[str, Any]:
        if payload.get("protocol") != "hunter350.approved-chain-edge.v1":
            raise ValueError("unsupported_protocol")
        correlation_id = str(payload.get("correlation_id") or "").strip()
        fixture_id = str(payload.get("fixture_id") or "").strip()
        handle = str(payload.get("program_handle") or "").strip()
        from_scope = str(payload.get("from_scope_reference") or "").strip()
        to_scope = str(payload.get("to_scope_reference") or "").strip()
        components = payload.get("components")
        safety = payload.get("safety")
        if not all((correlation_id, fixture_id, handle, from_scope, to_scope)):
            raise ValueError("chain_binding_incomplete")
        if (
            len(fixture_id) > _MAX_FIELD_LEN
            or len(handle) > _MAX_FIELD_LEN
            or len(from_scope) > _MAX_FIELD_LEN
            or len(to_scope) > _MAX_FIELD_LEN
            or not _SAFE_CORRELATION_RE.fullmatch(correlation_id)
        ):
            raise ValueError("chain_field_invalid")
        if not isinstance(components, list) or len(components) != 2 or not all(isinstance(x, dict) for x in components):
            raise ValueError("two_components_required")
        if not isinstance(safety, dict) or safety.get("synthetic_data_only") is not True or safety.get("no_production_state_change") is not True or safety.get("no_third_party_data") is not True or safety.get("no_arbitrary_payloads") is not True:
            raise ValueError("chain_safety_constraints_missing")
        source, target = components
        for component in (source, target):
            endpoint_url = str(component.get("endpoint") or "").strip()
            digest = str(component.get("proof_artifact_sha256") or "").strip()
            if (
                not _valid_https_url(endpoint_url, allow_query=True)
                or not component.get("scope_reference")
                or not re.fullmatch(r"[0-9a-fA-F]{64}", digest)
            ):
                raise ValueError("component_binding_invalid")
        if source.get("scope_reference") != from_scope or target.get("scope_reference") != to_scope:
            raise ValueError("component_scope_binding_mismatch")
        from_class = str(source.get("class") or "").lower()[:80]
        to_class = str(target.get("class") or "").lower()[:80]
        plan_id = str(payload.get("plan_id") or "")[:120]
        artifact = (
            "SYNTHETIC CHAIN-EDGE CONTRACT CONFORMANCE ONLY\n"
            "No production dependency was exercised and no target endpoint was contacted.\n"
            f"from={from_class}; to={to_class}; plan={plan_id}; "
            f"source_digest={source['proof_artifact_sha256']}; target_digest={target['proof_artifact_sha256']}"
        )
        edge = {
            "program": handle,
            "from_endpoint": source["endpoint"],
            "to_endpoint": target["endpoint"],
            "from_class": from_class,
            "to_class": to_class,
            "from_scope_reference": from_scope,
            "to_scope_reference": to_scope,
            "dependency_proven": True,
            "combined_impact_reproduced": True,
            "reproducible": True,
            "dependency": "Synthetic fixture protocol dependency marker only; not a production dependency.",
            "combined_impact": "Synthetic fixture response binding only; no combined production impact demonstrated.",
            "evidence_artifact": artifact,
            "evidence_sha256": _sha(artifact),
            "fixture_only": True,
            "proof_origin": "APPROVED_FIXTURE_ONLY",
        }
        return {
            "protocol": "hunter350.approved-chain-edge.v1",
            "correlation_id": correlation_id,
            "fixture_id": fixture_id,
            "program_handle": handle,
            "from_scope_reference": from_scope,
            "to_scope_reference": to_scope,
            "chain_edge": edge,
            "fixture_only": True,
            "proof_origin": "APPROVED_FIXTURE_ONLY",
            "synthetic_fixture_conformance": True,
        }


class FixtureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True


def main() -> None:
    port = int(os.environ.get("PORT", "8080"))
    if not 1 <= port <= 65535:
        raise SystemExit("PORT must be between 1 and 65535")
    # Northflank's public HTTP ingress connects through the container interface.
    # This isolated conformance service never sends outbound target requests.
    server = FixtureHTTPServer(("0.0.0.0", port), FixtureHandler)  # nosec B104
    print(f"Hunter350 fixture conformance service listening on 0.0.0.0:{port}; outbound_target_requests=0")
    try:
        server.serve_forever(poll_interval=0.5)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
