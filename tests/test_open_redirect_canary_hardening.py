"""Regression tests for open-redirect canary callback/Location hardening.

The owned-callback destination must be resolved and validated as a public
HTTPS destination before it is sent (a callback template pointing at
loopback/private/link-local/reserved hosts must fall back to the inert
.invalid canary), and a returned redirect Location must strictly
match the single permitted origin before it can be recorded as an owned
callback signal. Redirects are never followed, and the callback token must
never appear in evidence (only its SHA-256, as before).
"""
import hashlib
import socket
import unittest
from unittest.mock import Mock, patch
from urllib.parse import parse_qs, urlsplit

from hunter350.autonomous_validation import (
    _strict_redirect_location,
    _validated_callback_destination,
    run_autonomous_live_checks,
)
from hunter350.safe_http import _PinnedHTTPSConnection, resolve_public_https_target
from hunter350.scope import ScopedAsset

PUBLIC_IP = "93.184.216.34"


def _answer(ip, port=443):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


class CallbackDestinationValidationTests(unittest.TestCase):
    def _validate(self, template, ip=PUBLIC_IP):
        with patch("hunter350.safe_http.socket.getaddrinfo",
                   return_value=_answer(ip)):
            return _validated_callback_destination(template, "unit-token")

    def test_public_https_callback_accepted(self):
        destination, host, status = self._validate(
            "https://callback.example/{{token}}")
        self.assertEqual(status, "VALIDATED_PUBLIC_HTTPS")
        self.assertEqual(host, "callback.example")
        self.assertEqual(destination, "https://callback.example/unit-token")

    def test_public_https_ip_literal_accepted(self):
        _destination, host, status = self._validate(
            "https://93.184.216.34/{{token}}")
        self.assertEqual(status, "VALIDATED_PUBLIC_HTTPS")
        self.assertEqual(host, PUBLIC_IP)

    def test_http_callback_rejected(self):
        destination, host, status = self._validate(
            "http://callback.example/{{token}}")
        self.assertEqual((destination, host, status),
                         ("", "", "REJECTED_UNSAFE_DESTINATION"))

    def test_loopback_private_linklocal_reserved_rejected(self):
        for ip in ("127.0.0.1", "10.0.0.8", "192.168.1.2",
                   "169.254.169.254", "192.0.2.10", "::1"):
            with self.subTest(ip=ip):
                destination, host, status = self._validate(
                    "https://callback.example/{{token}}", ip=ip)
                self.assertEqual(status, "REJECTED_UNSAFE_DESTINATION")
                self.assertEqual(destination, "")
                self.assertEqual(host, "")

    def test_mixed_public_and_private_dns_rejected(self):
        answers = _answer(PUBLIC_IP) + _answer("10.0.0.4")
        with patch("hunter350.safe_http.socket.getaddrinfo",
                   return_value=answers):
            destination, _host, status = _validated_callback_destination(
                "https://callback.example/{{token}}", "unit-token")
        self.assertEqual(status, "REJECTED_UNSAFE_DESTINATION")
        self.assertEqual(destination, "")

    def test_userinfo_port_fragment_and_malformed_templates_rejected(self):
        for template in (
            "https://user@callback.example/{{token}}",
            "https://user:pass@callback.example/{{token}}",
            "https://callback.example:8443/{{token}}",
            "https://callback.example:99999/{{token}}",
            "https://callback.example/{{token}}#fragment",
            "https://callback.example\\{{token}}",
        ):
            with self.subTest(template=template):
                destination, _host, status = self._validate(template)
                self.assertEqual(status, "REJECTED_UNSAFE_DESTINATION")
                self.assertEqual(destination, "")

    def test_unconfigured_template_is_not_validated(self):
        for template in ("", "https://callback.example/static"):
            with self.subTest(template=template):
                self.assertEqual(
                    _validated_callback_destination(template, "unit-token"),
                    ("", "", "NOT_CONFIGURED"))


class StrictRedirectLocationTests(unittest.TestCase):
    BASE = "https://example.com/redirect"
    HOST = "callback.example"

    def test_valid_https_location_accepted(self):
        valid, resolved = _strict_redirect_location(
            "https://callback.example/token", self.BASE, self.HOST)
        self.assertTrue(valid)
        self.assertEqual(resolved.hostname, "callback.example")

    def test_http_userinfo_port_fragment_malformed_rejected(self):
        for location in (
            "http://callback.example/token",
            "https://attacker@callback.example/token",
            "https://callback.example:8443/token",
            "https://callback.example:99999/token",
            "https://callback.example/token#fragment",
            "https://callback.example\\token",
            "https://evil.example/token",
            "//evil.example/token",
            "https://[::1/token",
        ):
            with self.subTest(location=location):
                valid, _resolved = _strict_redirect_location(
                    location, self.BASE, self.HOST)
                self.assertFalse(valid)


class PinnedConnectionTests(unittest.TestCase):
    def test_connection_uses_validated_ip_even_if_dns_changes(self):
        """DNS rebinding: resolution flips public->private after validation.

        The actual outbound connection must still go to the validated
        public IP (socket.create_connection destination), with no second
        DNS resolution at connect time.
        """
        lookups = []

        def changing_dns(host, port, *args, **kwargs):
            lookups.append(host)
            ip = PUBLIC_IP if len(lookups) == 1 else "10.0.0.4"
            return _answer(ip, port)

        with patch("hunter350.safe_http.socket.getaddrinfo",
                   side_effect=changing_dns):
            host, pinned_ip, port = resolve_public_https_target(
                "https://callback.example/token")
        self.assertEqual((host, pinned_ip, port),
                         ("callback.example", PUBLIC_IP, 443))
        self.assertEqual(lookups, ["callback.example"])

        context = Mock()
        wrapped = Mock()
        context.wrap_socket.return_value = wrapped
        connection = _PinnedHTTPSConnection(
            host, pinned_ip=pinned_ip, timeout=4, context=context)
        raw_socket = Mock()
        with patch("hunter350.safe_http.socket.getaddrinfo",
                   side_effect=AssertionError("DNS re-resolved at connect time")), \
             patch("hunter350.safe_http.socket.create_connection",
                   return_value=raw_socket) as connect:
            connection.connect()
        connect.assert_called_once_with((PUBLIC_IP, 443), 4, None)
        context.wrap_socket.assert_called_once_with(
            raw_socket, server_hostname="callback.example")
        self.assertIs(connection.sock, wrapped)


class OpenRedirectCanaryIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "sample-program",
            "policy": "allowed",
            "research_eligible": True,
        }
        self.asset = ScopedAsset(
            identifier="https://example.com",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=True,
            instruction="",
            max_severity="critical",
            scope_reference="scope-a",
            program_handle="sample-program",
        )
        self.scan = {
            "observations": [{
                "url": "https://example.com/redirect",
                "scope_reference": "scope-a",
                "surface_manifest": {
                    "inventory_truncated": False,
                    "pagination_complete": True,
                    "cycle_complete": True,
                    "endpoints": [{
                        "url": "https://example.com/redirect",
                        "declared_methods": ["GET"],
                        "query_parameter_names": ["next"],
                        "class_hints": [],
                    }],
                },
            }],
        }

    def _run(self, location_builder, *, status=302,
             template="https://callback.example/{{token}}",
             dns_ip=PUBLIC_IP, transport_failure=False):
        captured = []
        dns_hosts = []

        def fake_dns(host, port, *args, **kwargs):
            dns_hosts.append(host)
            return _answer(dns_ip, port)

        def fake_request(url, method="GET", body=None, headers=None,
                         timeout=8):
            values = parse_qs(urlsplit(url).query).get("next", [])
            value = values[0] if values else ""
            if (value.startswith("https://callback.example/")
                    or value == "https://hunter350.invalid/"):
                captured.append(value)
                if transport_failure:
                    return {"status": None, "error": "URLError",
                            "body_bytes": 0}
                token = value.rsplit("/", 1)[-1] if (
                    value.startswith("https://callback.example/")) else ""
                location = location_builder(value, token, url)
                response_headers = (
                    {"Location": location} if location is not None else {})
                return {"status": status, "headers": response_headers,
                        "body": "", "has_set_cookie": False}
            return {"status": 200, "headers": {}, "body": "",
                    "has_set_cookie": False}

        env = {"H350_SSRF_CALLBACK_URL_TEMPLATE": template or ""}
        with patch("hunter350.autonomous_validation._current_assets",
                   return_value=[self.asset]), \
             patch("hunter350.autonomous_validation._request",
                   side_effect=fake_request), \
             patch("hunter350.autonomous_validation.probe_cors",
                   return_value={"status": 204}), \
             patch("hunter350.autonomous_validation.time.sleep"), \
             patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                   side_effect=lambda *args, **kwargs: (lambda: True)), \
             patch.dict("os.environ", env), \
             patch("hunter350.safe_http.socket.getaddrinfo",
                   side_effect=fake_dns):
            result = run_autonomous_live_checks(
                self.program, self.scan, max_checks=20, delay=0)
        rows = [row for row in result["results"]
                if row.get("check") == "OPEN_REDIRECT_CANARY"]
        self.assertEqual(len(rows), 1, result["results"])
        return rows[0], captured, dns_hosts, result

    def test_valid_owned_callback_signal_and_token_secrecy(self):
        row, captured, dns_hosts, result = self._run(
            lambda destination, token, url: destination)
        self.assertEqual(len(captured), 1)
        token = captured[0].rsplit("/", 1)[-1]
        self.assertTrue(token)
        self.assertEqual(row["status"], "REDIRECT_SIGNAL_OWNED_CALLBACK")
        self.assertTrue(row["redirector_destination_owned"])
        self.assertTrue(row["external_location"])
        self.assertEqual(row["callback_validation_status"],
                         "VALIDATED_PUBLIC_HTTPS")
        self.assertEqual(row["callback_host"], "callback.example")
        self.assertEqual(row["location_validation_status"],
                         "VALIDATED_OWNED_CALLBACK")
        self.assertEqual(row["proof_status"], "NOT_PROVEN")
        self.assertFalse(row["redirects_followed"])
        self.assertEqual(
            row["callback_token_sha256"],
            hashlib.sha256(token.encode()).hexdigest())
        # Neither the token nor the full callback destination may leak
        # into evidence/results; only the SHA-256 is retained.
        self.assertNotIn(token, repr(row))
        self.assertNotIn(token, repr(result["results"]))
        self.assertNotIn(captured[0], repr(row))
        # The callback host was resolved exactly once for validation.
        self.assertEqual(dns_hosts.count("callback.example"), 1)

    def test_rejected_callback_falls_back_to_inert_canary(self):
        row, captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: destination,
            dns_ip="169.254.169.254")
        self.assertEqual(captured, ["https://hunter350.invalid/"])
        self.assertEqual(row["callback_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["callback_token_sha256"], "")
        self.assertEqual(row["proof_status"], "NOT_PROVEN")

    def test_http_callback_template_never_sent(self):
        row, captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: destination,
            template="http://callback.example/{{token}}")
        self.assertEqual(captured, ["https://hunter350.invalid/"])
        self.assertEqual(row["callback_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")

    def test_unconfigured_canary_behavior_preserved(self):
        row, captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: destination, template="")
        self.assertEqual(captured, ["https://hunter350.invalid/"])
        self.assertEqual(row["callback_validation_status"], "NOT_CONFIGURED")
        self.assertEqual(row["status"], "REDIRECT_SIGNAL")
        self.assertTrue(row["external_location"])
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["location_validation_status"],
                         "VALIDATED_EXTERNAL_DESTINATION")
        self.assertEqual(row["callback_token_sha256"], "")

    def test_unsafe_locations_rejected(self):
        cases = {
            "http_scheme": lambda d, t, u: f"http://callback.example/{t}",
            "unrelated_host": lambda d, t, u: f"https://evil.example/{t}",
            "protocol_relative_unrelated": lambda d, t, u: f"//evil.example/{t}",
            "userinfo": lambda d, t, u: f"https://attacker@callback.example/{t}",
            "unexpected_port": lambda d, t, u: f"https://callback.example:8443/{t}",
            "malformed_port": lambda d, t, u: f"https://callback.example:99999/{t}",
            "fragment": lambda d, t, u: f"{d}#fragment",
            "backslash": lambda d, t, u: d.replace("/", "\\", 1),
            "token_in_userinfo": lambda d, t, u: f"https://{t}@callback.example/x",
        }
        for name, builder in cases.items():
            with self.subTest(case=name):
                row, captured, _dns_hosts, _result = self._run(builder)
                self.assertEqual(len(captured), 1)
                self.assertFalse(row["redirector_destination_owned"])
                self.assertFalse(row["external_location"])
                self.assertEqual(row["status"], "NOT_OBSERVED")
                self.assertEqual(row["location_validation_status"],
                                 "REJECTED_UNSAFE_DESTINATION")
                self.assertEqual(row["callback_token_sha256"], "")
                self.assertEqual(row["proof_status"], "NOT_PROVEN")
                token = captured[0].rsplit("/", 1)[-1]
                self.assertNotIn(token, repr(row))

    def test_non_redirect_status_with_location_is_not_a_signal(self):
        row, _captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: destination, status=200)
        self.assertFalse(row["redirector_destination_owned"])
        self.assertFalse(row["external_location"])
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertEqual(row["location_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")

    def test_redirect_loop_is_not_followed(self):
        row, captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: url)
        # Exactly one bounded request for the canary; no follow-up
        # requests chasing the self-referential Location.
        self.assertEqual(len(captured), 1)
        self.assertFalse(row["redirects_followed"])
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["location_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")

    def test_transport_failure_is_inconclusive(self):
        row, captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: destination,
            transport_failure=True)
        self.assertEqual(len(captured), 1)
        self.assertEqual(row["location_validation_status"],
                         "INCONCLUSIVE_NETWORK_FAILURE")
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["callback_token_sha256"], "")

    def test_no_location_is_not_observed(self):
        row, _captured, _dns_hosts, _result = self._run(
            lambda destination, token, url: None)
        self.assertEqual(row["location_validation_status"], "NOT_OBSERVED")
        self.assertEqual(row["status"], "NOT_OBSERVED")


if __name__ == "__main__":
    unittest.main()
