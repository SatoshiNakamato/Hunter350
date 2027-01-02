"""Tests for public-only DNS-pinned HTTPS transport."""
import io
import json
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from urllib.error import URLError
from urllib.request import Request

from hunter350.safe_http import (
    _HTTP_DIAG_MAX_KEYS,
    _HTTP_DIAG_MAX_OVERFLOW_KEYS,
    _HTTP_DIAG_OVERFLOW,
    _HTTP_DIAG_STATE,
    _emit_http_diagnostic,
    _PinnedHTTPSConnection,
    _reset_http_diagnostic_aggregator,
    _sanitized_endpoint_fields,
    resolve_public_https_target,
    safe_https_opener,
    transport_error_fields,
    user_agent_for_url,
)

# Captured at import, before any mocking patches the shared socket module.
_REAL_GETADDRINFO = socket.getaddrinfo
_REAL_CREATE_CONNECTION = socket.create_connection


def _answer(ip, port=443):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


class SafeHttpTests(unittest.TestCase):
    def test_rejects_private_and_reserved_addresses(self):
        for address in ("127.0.0.1", "10.0.0.8", "169.254.169.254", "192.168.1.2"):
            with self.subTest(address=address), patch(
                "hunter350.safe_http.socket.getaddrinfo", return_value=_answer(address)
            ), self.assertRaises(URLError):
                resolve_public_https_target("https://target.example/")

    def test_dns_preflight_error_preserves_safe_failure_reason(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            side_effect=socket.gaierror("Name or service not known"),
        ), self.assertRaises(URLError) as raised:
            safe_https_opener("https://api.groq.com/openai/v1/chat/completions")
        self.assertIn("gaierror", str(raised.exception))
        self.assertIn("Name or service not known", str(raised.exception))

    def test_rejects_mixed_public_and_private_dns_answers(self):
        answers = _answer("93.184.216.34") + _answer("10.0.0.4")
        with patch("hunter350.safe_http.socket.getaddrinfo", return_value=answers), self.assertRaises(URLError):
            resolve_public_https_target("https://target.example/")

    def test_rejects_empty_userinfo_zero_port_and_control_character_urls(self):
        for url in (
            "https://@target.example/", "https://target.example:0/",
            "https://target.example/ok\\nhttps://evil.example/",
            "https://target.example/path\\\\..\\\\admin",
        ):
            with self.subTest(url=url), self.assertRaises(URLError):
                resolve_public_https_target(url)

    def test_rejects_private_ipv4_embedded_in_nat64(self):
        self.assertFalse(__import__("hunter350.safe_http", fromlist=["_is_public_ip"])._is_public_ip(
            "64:ff9b::a9fe:a9fe"
        ))
        self.assertFalse(__import__("hunter350.safe_http", fromlist=["_is_public_ip"])._is_public_ip(
            "::ffff:169.254.169.254"
        ))

    def test_rejects_credentials_and_nonstandard_ports(self):
        for url in (
            "https://user:pass@target.example/",
            "https://target.example:8443/",
        ):
            with self.subTest(url=url), self.assertRaises(URLError):
                resolve_public_https_target(url)

    def test_allows_public_http_default_port_and_pins_the_connection(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34", 80),
        ):
            self.assertEqual(
                resolve_public_https_target("http://target.example/"),
                ("target.example", "93.184.216.34", 80),
            )
            opener = safe_https_opener("http://target.example/path")
        pinned = next(handler for handler in opener.handlers
                      if type(handler).__name__ == "_PinnedHTTPHandler")
        self.assertEqual(pinned._pinned_host, "target.example")
        self.assertEqual(pinned._pinned_ip, "93.184.216.34")
        self.assertEqual(pinned._pinned_port, 80)

    def test_http_connection_uses_pinned_ip_without_dns_relookup(self):
        connection = __import__("hunter350.safe_http", fromlist=["_PinnedHTTPConnection"])._PinnedHTTPConnection(
            "target.example", pinned_ip="93.184.216.34", timeout=4
        )
        raw_socket = unittest.mock.Mock()
        with patch("hunter350.safe_http.socket.create_connection", return_value=raw_socket) as connect:
            connection.connect()
        connect.assert_called_once_with(("93.184.216.34", 80), 4, None)
        self.assertIs(connection.sock, raw_socket)

    def test_opener_pins_the_public_address_and_disables_environment_proxies(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            opener = safe_https_opener("https://target.example/path")
        pinned = next(handler for handler in opener.handlers
                      if type(handler).__name__ == "_PinnedHTTPSHandler")
        self.assertEqual(pinned._pinned_host, "target.example")
        self.assertEqual(pinned._pinned_ip, "93.184.216.34")
        self.assertFalse(any(type(handler).__name__ == "ProxyHandler"
                             for handler in opener.handlers))
        default_transport_handlers = {
            "HTTPHandler", "HTTPSHandler", "HTTPRedirectHandler", "FTPHandler",
            "FileHandler", "DataHandler", "UnknownHandler",
        }
        self.assertFalse(default_transport_handlers.intersection(
            type(handler).__name__ for handler in opener.handlers
        ))

    def test_https_handler_uses_context_without_private_check_hostname_attribute(self):
        with patch(
            "hunter350.safe_http.socket.getaddrinfo",
            return_value=_answer("93.184.216.34"),
        ):
            opener = safe_https_opener("https://target.example/path")
        handler = next(
            item for item in opener.handlers
            if type(item).__name__ == "_PinnedHTTPSHandler"
        )
        self.assertFalse(hasattr(handler, "_check_hostname"))
        marker = object()
        with patch.object(handler, "do_open", return_value=marker) as do_open:
            result = handler.https_open(Request("https://target.example/path"))
        self.assertIs(result, marker)
        self.assertIs(do_open.call_args.kwargs["context"], handler._context)
        self.assertNotIn("check_hostname", do_open.call_args.kwargs)

    def test_connection_uses_the_pinned_ip_without_resolving_hostname_again(self):
        context = Mock()
        connection = _PinnedHTTPSConnection(
            "target.example", pinned_ip="93.184.216.34",
            timeout=4, context=context,
        )
        raw_socket = unittest.mock.Mock()
        wrapped_socket = unittest.mock.Mock()
        context.wrap_socket.return_value = wrapped_socket
        with patch("hunter350.safe_http.socket.create_connection", return_value=raw_socket) as connect:
            connection.connect()
        connect.assert_called_once_with(("93.184.216.34", 443), 4, None)
        context.wrap_socket.assert_called_once_with(raw_socket, server_hostname="target.example")
        self.assertIs(connection.sock, wrapped_socket)

    def test_required_program_user_agent_configuration_error_is_not_silenced(self):
        from hunter350.program_library import ProgramLibraryError

        with patch("hunter350.program_library.load_programs",
                   side_effect=ProgramLibraryError("required User-Agent missing")), self.assertRaises(ProgramLibraryError):
            user_agent_for_url("https://admin.wickr.com/", "generic-fallback")

    def test_program_user_agent_is_selected_only_for_exact_eligible_scope(self):
        program = {
            "handle": "wickr",
            "request_user_agent": "wickrvrpresearcher_iNeed2p",
            "_scope": [
                {"id": "admin", "attributes": {"asset_type": "DOMAIN", "asset_identifier": "admin.wickr.com", "eligible_for_submission": True, "eligible_for_bounty": True, "instruction": ""}},
                {"id": "www", "attributes": {"asset_type": "DOMAIN", "asset_identifier": "www.wickr.com", "eligible_for_submission": True, "eligible_for_bounty": False, "instruction": ""}},
                {"id": "support", "attributes": {"asset_type": "DOMAIN", "asset_identifier": "support.wickr.com", "eligible_for_submission": False, "eligible_for_bounty": False, "instruction": ""}},
            ],
        }
        with patch("hunter350.program_library.load_programs", return_value=[program]):
            self.assertEqual(user_agent_for_url("https://admin.wickr.com/", "fallback"), "wickrvrpresearcher_iNeed2p")
            self.assertEqual(user_agent_for_url("https://www.wickr.com/", "fallback"), "wickrvrpresearcher_iNeed2p")
            self.assertEqual(user_agent_for_url("https://support.wickr.com/", "fallback"), "fallback")
            self.assertEqual(user_agent_for_url("https://evil-wickr.com/", "fallback"), "fallback")


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI required to generate test certificates")
class RealCertificateVerificationTests(unittest.TestCase):
    """Real TLS handshakes against a local test server.

    Unlike the Mock-context tests above, these run the production
    ``safe_https_opener`` opener (production handler, pinned connection,
    and the default HTTPS context the connection creates) against a
    loopback TLS server with generated certificates. Only DNS answers
    and the TCP dial destination are substituted (the pinned public IP
    is fictional, so the dial is redirected to the loopback server
    while the captured address is asserted to be the pinned IP). The
    TLS handshake, certificate verification, and hostname check are
    real: the client trusts the generated CA via ``SSL_CERT_FILE``,
    the standard environment trust-store override honored by
    ``ssl.create_default_context``.
    """

    HOST = "target.example"
    PUBLIC_IP = "93.184.216.34"

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory(prefix="hunter350-tls-tests-")
        cls.addClassCleanup(cls._tmpdir.cleanup)
        root = cls._tmpdir.name

        def path(name):
            return os.path.join(root, name)

        def openssl(*args):
            subprocess.run(("openssl", *args), check=True,
                           capture_output=True, text=True, timeout=60)

        for ca in ("ca1", "ca2"):
            openssl("req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", path(f"{ca}.key"), "-out", path(f"{ca}.crt"),
                    "-days", "2", "-nodes", "-subj", f"/CN=Hunter350-Test-{ca}",
                    "-addext", "basicConstraints=critical,CA:TRUE",
                    "-addext", "keyUsage=critical,keyCertSign,cRLSign")
        openssl("req", "-newkey", "rsa:2048", "-keyout", path("server.key"),
                "-out", path("server.csr"), "-nodes", "-subj", f"/CN={cls.HOST}")

        def issue(name, ca, san):
            ext_path = path(f"{name}.ext")
            with open(ext_path, "w", encoding="ascii") as handle:
                handle.write(f"[ext]\nsubjectAltName={san}\n")
            openssl("x509", "-req", "-in", path("server.csr"),
                    "-CA", path(f"{ca}.crt"), "-CAkey", path(f"{ca}.key"),
                    "-CAcreateserial", "-out", path(f"{name}.crt"),
                    "-days", "2", "-extfile", ext_path, "-extensions", "ext")

        issue("valid", "ca1", f"DNS:{cls.HOST}")
        issue("mismatch", "ca1", "DNS:other.example")
        issue("untrusted", "ca2", f"DNS:{cls.HOST}")
        cls._ca = path("ca1.crt")
        cls._server_key = path("server.key")
        cls._certs = {name: path(f"{name}.crt")
                      for name in ("valid", "mismatch", "untrusted")}

    def _serve_once(self, cert_name):
        """Start a loopback TLS server for exactly one handshake."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(self._certs[cert_name], self._server_key)
        sni_names = []
        context.set_servername_callback(
            lambda _sslobj, server_name, _ctx: sni_names.append(server_name))
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(10)
        port = listener.getsockname()[1]
        events = []

        def serve():
            try:
                connection, _peer = listener.accept()
                try:
                    tls_socket = context.wrap_socket(connection,
                                                     server_side=True)
                except ssl.SSLError as exc:
                    events.append(("handshake_error", type(exc).__name__))
                    return
                data = b""
                while b"\r\n\r\n" not in data:
                    chunk = tls_socket.recv(4096)
                    if not chunk:
                        break
                    data += chunk
                events.append(("request",
                               data.decode("iso-8859-1").split("\r\n")[0]))
                tls_socket.sendall(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n"
                    b"Connection: close\r\n\r\n")
                tls_socket.close()
            except OSError as exc:
                events.append(("server_error", type(exc).__name__))
            finally:
                listener.close()

        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        return port, thread, sni_names, events

    def _open(self, cert_name):
        """Open https://target.example/path through the production opener
        against a one-shot local TLS server presenting ``cert_name``."""
        port, thread, sni_names, events = self._serve_once(cert_name)
        connect_addresses = []

        def fake_getaddrinfo(host, port_arg, *args, **kwargs):
            if host in ("127.0.0.1", "localhost", "::1"):
                return _REAL_GETADDRINFO(host, port_arg, *args, **kwargs)
            return _answer(self.PUBLIC_IP, port_arg)

        def fake_create_connection(address, timeout=None,
                                   source_address=None):
            connect_addresses.append(address)
            return _REAL_CREATE_CONNECTION(
                ("127.0.0.1", port), timeout=timeout)

        with patch.dict(os.environ, {"SSL_CERT_FILE": self._ca}), \
             patch("hunter350.safe_http.socket.getaddrinfo",
                   side_effect=fake_getaddrinfo), \
             patch("hunter350.safe_http.socket.create_connection",
                   side_effect=fake_create_connection):
            opener = safe_https_opener(f"https://{self.HOST}/path")
            try:
                with opener.open(
                        Request(f"https://{self.HOST}/path"),
                        timeout=5) as response:
                    outcome = ("ok", response.status, response.read())
            except URLError as exc:
                outcome = ("error", exc, transport_error_fields(exc))
        thread.join(10)
        self.assertFalse(thread.is_alive(), "TLS server thread did not finish")
        return outcome, connect_addresses, sni_names, events

    def test_default_https_context_verifies_certificates_and_hostname(self):
        # The context the production connection creates
        # (ssl._create_default_https_context) under the test trust store.
        with patch.dict(os.environ, {"SSL_CERT_FILE": self._ca}):
            context = ssl._create_default_https_context()
        self.assertTrue(context.check_hostname)
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)

    def test_trusted_certificate_for_hostname_succeeds_over_real_tls(self):
        outcome, addresses, sni_names, events = self._open("valid")
        self.assertEqual(outcome, ("ok", 200, b""))
        # Socket dialed the pinned IP (captured before loopback redirect);
        # SNI and certificate verification used the original hostname.
        self.assertEqual(addresses, [(self.PUBLIC_IP, 443)])
        self.assertEqual(sni_names, [self.HOST])
        self.assertEqual(events, [("request", "GET /path HTTP/1.1")])

    def test_untrusted_certificate_rejected_over_real_tls(self):
        outcome, addresses, sni_names, events = self._open("untrusted")
        self.assertEqual(outcome[0], "error")
        _kind, _exc, fields = outcome
        self.assertEqual(fields["error_class"], "tls")
        self.assertEqual(fields["exception_type"], "SSLCertVerificationError")
        self.assertEqual(fields["os_error"], "certificate_verification_failed")
        self.assertEqual(addresses, [(self.PUBLIC_IP, 443)])
        self.assertEqual(sni_names, [self.HOST])
        self.assertEqual(events[0][0], "handshake_error")

    def test_hostname_mismatched_certificate_rejected_over_real_tls(self):
        outcome, addresses, sni_names, events = self._open("mismatch")
        self.assertEqual(outcome[0], "error")
        _kind, _exc, fields = outcome
        self.assertEqual(fields["error_class"], "tls")
        self.assertEqual(fields["exception_type"], "SSLCertVerificationError")
        self.assertEqual(fields["os_error"], "certificate_verification_failed")
        self.assertEqual(addresses, [(self.PUBLIC_IP, 443)])
        # SNI was the original hostname, so verification ran against it,
        # not against the pinned IP or the presented certificate name.
        self.assertEqual(sni_names, [self.HOST])
        self.assertEqual(events[0][0], "handshake_error")


class HttpDiagnosticAggregationTests(unittest.TestCase):
    """Sanitized endpoint fields + bounded aggregation of HTTP errors."""

    def setUp(self):
        _reset_http_diagnostic_aggregator()

    def tearDown(self):
        _reset_http_diagnostic_aggregator()

    def _emit(self, fields, now):
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            _emit_http_diagnostic("http_error_response", fields, now=now)
        return [json.loads(line) for line in buffer.getvalue().splitlines() if line.strip()]

    def _fields(self, **overrides):
        fields = {"phase": "discovery_observe", "error_class": "http_response",
                  "exception_type": "HTTPError", "http_status": 404,
                  "host": "example.com", "path_class": "missing", "path_depth": 2}
        fields.update(overrides)
        return fields

    def test_endpoint_fields_never_leak_secrets(self):
        fields = _sanitized_endpoint_fields(
            "https://user:pw123@Example.COM/reset/TOKENVALUE123?token=secret-token-999&q=x#frag")
        rendered = json.dumps(fields)
        self.assertEqual(fields["host"], "example.com")
        self.assertEqual(fields["path_class"], "reset")
        self.assertEqual(fields["path_depth"], 2)
        for secret in ("pw123", "TOKENVALUE123", "secret-token-999", "user", "frag"):
            self.assertNotIn(secret, rendered)

    def test_endpoint_fields_root_and_other_classes(self):
        self.assertEqual(
            _sanitized_endpoint_fields("https://example.com/?a=b")["path_class"], "root")
        self.assertEqual(
            _sanitized_endpoint_fields("https://example.com/%65vil/deep")["path_class"], "other")
        deep = _sanitized_endpoint_fields("https://example.com/" + "/".join(["a"] * 20))
        self.assertEqual(deep["path_depth"], 9)
        garbage = _sanitized_endpoint_fields("not a url at all")
        self.assertNotIn("host", garbage)
        self.assertEqual(garbage["path_class"], "other")

    def test_first_emits_repeats_suppressed_rollover_summarizes(self):
        first = self._emit(self._fields(), now=100.0)
        self.assertEqual(len(first), 1)
        self.assertEqual(first[0]["event"], "http_error_response")
        self.assertEqual(first[0]["phase"], "discovery_observe")
        self.assertEqual(first[0]["http_status"], 404)
        self.assertEqual(self._emit(self._fields(), now=110.0), [])
        self.assertEqual(self._emit(self._fields(), now=130.0), [])
        rollover = self._emit(self._fields(), now=161.0)
        self.assertEqual([row["event"] for row in rollover],
                         ["http_error_response_summary", "http_error_response"])
        self.assertEqual(rollover[0]["count"], 3)
        self.assertEqual(rollover[0]["host"], "example.com")
        self.assertEqual(rollover[0]["window_seconds"], 60)

    def test_distinct_endpoints_emit_independently(self):
        self.assertEqual(len(self._emit(self._fields(), now=100.0)), 1)
        other_status = self._emit(self._fields(http_status=403), now=101.0)
        self.assertEqual(len(other_status), 1)
        other_host = self._emit(self._fields(host="other.example.org"), now=102.0)
        self.assertEqual(len(other_host), 1)
        # The original key is still inside its window.
        self.assertEqual(self._emit(self._fields(), now=103.0), [])

    def test_aggregator_key_cap_is_bounded_and_overflow_aggregates(self):
        # 300 unique hosts (same operation/status): the first 256 keys
        # emit individually; the rest share one coarse overflow bucket
        # keyed by (event, phase, status, exception), so total first-
        # window emission is bounded instead of one line per request.
        emitted = 0
        for index in range(300):
            emitted += len(self._emit(self._fields(host=f"h{index}.example.com"), now=100.0))
        self.assertEqual(emitted, _HTTP_DIAG_MAX_KEYS + 1)
        self.assertLessEqual(len(_HTTP_DIAG_STATE), _HTTP_DIAG_MAX_KEYS)
        self.assertLessEqual(len(_HTTP_DIAG_OVERFLOW), _HTTP_DIAG_MAX_OVERFLOW_KEYS + 1)

    def test_repeats_after_cap_reached_are_aggregated_not_logged(self):
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=100.0)
        # An unseen key after the cap emits once (overflow bucket)...
        first = self._emit(self._fields(host="late.example.com"), now=101.0)
        self.assertEqual(len(first), 1)
        self.assertTrue(first[0].get("overflow"))
        self.assertEqual(first[0]["host"], "late.example.com")
        # ...and its repeats are counted, not logged.
        for now in (102.0, 103.0, 104.0):
            self.assertEqual(self._emit(self._fields(host="late.example.com"), now=now), [])
        self.assertEqual(len(_HTTP_DIAG_STATE), _HTTP_DIAG_MAX_KEYS)

    def test_overflow_window_rollover_summarizes_without_host(self):
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=100.0)
        self._emit(self._fields(host="late.example.com"), now=101.0)
        self._emit(self._fields(host="late.example.com"), now=102.0)
        self._emit(self._fields(host="late.example.com"), now=103.0)
        # Keep the full-key table unexpired (steady churn) so the late
        # key cannot be promoted; its bucket window must roll over.
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=161.0)
        rollover = self._emit(self._fields(host="late.example.com"), now=162.0)
        summaries = [row for row in rollover if row["event"].endswith("_summary")]
        self.assertEqual(len(summaries), 1)
        self.assertTrue(summaries[0].get("overflow"))
        self.assertEqual(summaries[0]["count"], 3)
        self.assertNotIn("host", summaries[0])
        self.assertNotIn("path_class", summaries[0])
        self.assertEqual(summaries[0]["http_status"], 404)
        self.assertEqual(summaries[0]["phase"], "discovery_observe")

    def test_expired_entries_purged_and_summarized_under_pressure(self):
        # Fill the table at t=100, repeat one key so it has a count.
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=100.0)
        self._emit(self._fields(host="fill0.example.com"), now=101.0)
        self._emit(self._fields(host="fill0.example.com"), now=102.0)
        # At t=200 every window is expired; a new key purges them (the
        # counted one summarizes) instead of overflowing.
        lines = self._emit(self._fields(host="fresh.example.com"), now=200.0)
        events = [row["event"] for row in lines]
        self.assertIn("http_error_response", events)
        summaries = [row for row in lines if row["event"].endswith("_summary")]
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["host"], "fill0.example.com")
        self.assertEqual(summaries[0]["count"], 3)
        self.assertEqual(len(_HTTP_DIAG_STATE), 1)
        self.assertEqual(len(_HTTP_DIAG_OVERFLOW), 0)

    def test_overflow_path_never_leaks_secrets(self):
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=100.0)
        rendered = ""
        for now in (101.0, 102.0, 103.0):
            lines = self._emit(self._fields(host="late.example.com"), now=now)
            rendered += json.dumps(lines)
        lines = self._emit(self._fields(host="late.example.com"), now=200.0)
        rendered += json.dumps(lines)
        for secret in ("never-log-token", "creds", "secret-path"):
            self.assertNotIn(secret, rendered)


    def test_catch_all_overflow_never_merges_unrelated_events(self):
        # Beyond the coarse-bucket cap, overflow must not collapse
        # distinct event identities into one counter reported under
        # whichever event happens to roll the window. The catch-all
        # is keyed by (event, phase) and its summary carries no
        # borrowed status/exception classification.
        def emit(event, fields, now):
            from contextlib import redirect_stdout

            buffer = io.StringIO()
            with redirect_stdout(buffer):
                _emit_http_diagnostic(event, fields, now=now)
            return [json.loads(line)
                    for line in buffer.getvalue().splitlines() if line.strip()]

        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=100.0)
        for status in range(400, 400 + _HTTP_DIAG_MAX_OVERFLOW_KEYS):
            lines = self._emit(
                self._fields(host="late.example.com", http_status=status),
                now=101.0)
            self.assertEqual(len(lines), 1)
            self.assertTrue(lines[0].get("overflow"))
        transport = {"phase": "discovery_observe", "error_class": "timeout",
                     "exception_type": "TimeoutError",
                     "host": "late.example.com", "path_class": "missing",
                     "path_depth": 1}
        first = emit("transport_failure", transport, now=102.0)
        self.assertEqual(len(first), 1)
        self.assertTrue(first[0].get("overflow"))
        self.assertEqual(emit("transport_failure", transport, now=103.0), [])
        self.assertEqual(emit("transport_failure", transport, now=104.0), [])
        # A different event gets its own immediate overflow line, not a
        # silent increment of transport_failure's counter.
        other = self._emit(
            self._fields(host="late.example.com", http_status=499), now=105.0)
        self.assertEqual(len(other), 1)
        self.assertTrue(other[0].get("overflow"))
        # Keep full keys unexpired so the bucket (not a promoted full
        # key) rolls over at t=200.
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=199.0)
        rollover = emit("transport_failure", transport, now=200.0)
        summaries = [row for row in rollover
                     if row["event"] == "transport_failure_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["count"], 3)
        self.assertTrue(summaries[0].get("overflow"))
        self.assertEqual(summaries[0]["phase"], "discovery_observe")
        self.assertNotIn("error_class", summaries[0])
        self.assertNotIn("http_status", summaries[0])
        self.assertIsNone(summaries[0].get("exception_type"))


    def _fill_diagnostic_tables(self):
        # Saturate full keys (256) and coarse overflow buckets (16) so
        # further distinct identities must use catch-all buckets.
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=100.0)
        for status in range(400, 400 + _HTTP_DIAG_MAX_OVERFLOW_KEYS):
            self._emit(self._fields(host="late.example.com",
                                    http_status=status), now=101.0)

    def _emit_event(self, event, fields, now):
        from contextlib import redirect_stdout

        buffer = io.StringIO()
        with redirect_stdout(buffer):
            _emit_http_diagnostic(event, fields, now=now)
        return [json.loads(line)
                for line in buffer.getvalue().splitlines() if line.strip()]

    def test_unique_operation_and_event_labels_stay_bounded(self):
        # Unknown operation/event labels normalize into bounded
        # "__other__" catch-all categories: flooding hundreds of
        # unique labels cannot grow aggregator state without limit,
        # while known labels keep their own separation.
        from hunter350.safe_http import _DIAG_KNOWN_EVENTS, _DIAG_KNOWN_PHASES

        self._fill_diagnostic_tables()
        transport = {"phase": "discovery_observe", "error_class": "timeout",
                     "exception_type": "TimeoutError",
                     "host": "late.example.com", "path_class": "missing",
                     "path_depth": 1}
        for index in range(300):
            self._emit_event("transport_failure",
                             dict(transport, phase=f"op-{index}"), now=102.0)
        for index in range(50):
            self._emit_event(f"event-{index}",
                             self._fields(host="late.example.com",
                                          http_status=499), now=102.0)
        catch_all_bound = ((len(_DIAG_KNOWN_EVENTS) + 1)
                           * (len(_DIAG_KNOWN_PHASES) + 2))
        self.assertLessEqual(len(_HTTP_DIAG_STATE), _HTTP_DIAG_MAX_KEYS)
        self.assertLessEqual(
            len(_HTTP_DIAG_OVERFLOW),
            _HTTP_DIAG_MAX_OVERFLOW_KEYS + catch_all_bound)
        # Known phase keeps its own counter, separate from "__other__".
        self.assertEqual(
            len(self._emit_event("transport_failure", transport, now=103.0)), 1)
        self.assertEqual(
            self._emit_event("transport_failure", transport, now=104.0), [])
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=199.0)
        rollover = self._emit_event("transport_failure", transport, now=200.0)
        summaries = [row for row in rollover
                     if row["event"] == "transport_failure_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["phase"], "discovery_observe")
        self.assertEqual(summaries[0]["count"], 2)

    def test_opener_operation_labels_normalized_at_boundary(self):
        # safe_https_opener accepts arbitrary operation strings; the
        # director maps unknown labels to "__other__" so the emitted
        # phase (and therefore aggregator state) stays bounded.
        from contextlib import redirect_stdout

        from hunter350.safe_http import (
            _DIAG_KNOWN_EVENTS,
            _DIAG_KNOWN_PHASES,
            _DiagnosticOpenerDirector,
        )

        self._fill_diagnostic_tables()

        def fail(*_a, **_k):
            raise URLError(socket.gaierror(socket.EAI_NONAME, "x.example"))

        for index in range(40):
            opener = _DiagnosticOpenerDirector(operation=f"unique-op-{index}")
            self.assertEqual(opener._operation, "__other__")
            opener._open = fail
            buffer = io.StringIO()
            with redirect_stdout(buffer), self.assertRaises(URLError):
                opener.open("https://late.example.com/path")
        catch_all_bound = ((len(_DIAG_KNOWN_EVENTS) + 1)
                           * (len(_DIAG_KNOWN_PHASES) + 2))
        self.assertLessEqual(
            len(_HTTP_DIAG_OVERFLOW),
            _HTTP_DIAG_MAX_OVERFLOW_KEYS + catch_all_bound)
        self.assertEqual(
            _DiagnosticOpenerDirector(
                operation="discovery_observe")._operation,
            "discovery_observe")
        self.assertEqual(_DiagnosticOpenerDirector()._operation,
                         "http_request")


    def _director_emit(self, opener, target, now_buffer=None):
        buffer = io.StringIO()
        from contextlib import redirect_stdout

        with redirect_stdout(buffer), self.assertRaises(URLError):
            opener.open(target)
        return [json.loads(line)
                for line in buffer.getvalue().splitlines() if line.strip()]

    def test_director_emits_every_allow_listed_method(self):
        from hunter350.safe_http import _DiagnosticOpenerDirector

        def fail(*_a, **_k):
            raise URLError(socket.gaierror(socket.EAI_NONAME, "x.example"))

        for method in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE",
                       "OPTIONS"):
            with self.subTest(method=method):
                _reset_http_diagnostic_aggregator()
                opener = _DiagnosticOpenerDirector()
                opener._open = fail
                lines = self._director_emit(
                    opener,
                    Request("https://late.example.com/x", method=method))
                self.assertEqual(len(lines), 1)
                self.assertEqual(lines[0]["event"], "transport_failure")
                self.assertEqual(lines[0]["method"], method)

    def test_director_http_error_response_includes_method(self):
        from urllib.error import HTTPError

        from hunter350.safe_http import _DiagnosticOpenerDirector

        def fail(*_a, **_k):
            raise HTTPError(
                "https://late.example.com/x", 403, "Forbidden", {},
                io.BytesIO(b"{}"))

        opener = _DiagnosticOpenerDirector()
        opener._open = fail
        buffer = io.StringIO()
        from contextlib import redirect_stdout

        with redirect_stdout(buffer), self.assertRaises(HTTPError):
            opener.open(Request("https://late.example.com/x", method="HEAD"))
        lines = [json.loads(line)
                 for line in buffer.getvalue().splitlines() if line.strip()]
        self.assertEqual(len(lines), 1)
        self.assertEqual(lines[0]["event"], "http_error_response")
        self.assertEqual(lines[0]["method"], "HEAD")
        self.assertEqual(lines[0]["http_status"], 403)

    def test_missing_unknown_and_custom_methods_map_to_other(self):
        from hunter350.safe_http import _DiagnosticOpenerDirector

        def fail(*_a, **_k):
            raise URLError(socket.gaierror(socket.EAI_NONAME, "x.example"))

        class BrokenMethod(Request):
            def get_method(self):
                raise RuntimeError("boom")

        class NumericMethod(Request):
            def get_method(self):
                return 123

        cases = [
            "https://late.example.com/x",  # plain string: no representation
            Request("https://late.example.com/x", method="FROBNICATE"),
            NumericMethod("https://late.example.com/x"),
        ]
        for target in cases:
            with self.subTest(target=type(target).__name__):
                _reset_http_diagnostic_aggregator()
                opener = _DiagnosticOpenerDirector()
                opener._open = fail
                lines = self._director_emit(opener, target)
                self.assertEqual(lines[0]["method"], "__other__")
                self.assertNotIn("FROBNICATE", json.dumps(lines))
        # A get_method that raises cannot survive urllib's own audit
        # call inside OpenerDirector.open, so that branch is verified
        # at the helper level (defense for any representation).
        from hunter350.safe_http import _diag_method_key, _request_method_label

        self.assertEqual(
            _request_method_label(BrokenMethod("https://late.example.com/x")),
            "__other__")
        self.assertEqual(_request_method_label(object()), "__other__")
        self.assertEqual(_diag_method_key(None), "__other__")
        self.assertEqual(_diag_method_key("custom-method"), "__other__")
        self.assertEqual(_diag_method_key("options"), "OPTIONS")
        # Lowercase spellings normalize onto the allow-list, never raw.
        _reset_http_diagnostic_aggregator()
        opener = _DiagnosticOpenerDirector()
        opener._open = fail
        lines = self._director_emit(
            opener, Request("https://late.example.com/x", method="get"))
        self.assertEqual(lines[0]["method"], "GET")

    def test_method_separates_aggregation_and_summary(self):
        get_fields = dict(self._fields(), method="GET")
        head_fields = dict(self._fields(), method="HEAD")
        self.assertEqual(len(self._emit(get_fields, now=100.0)), 1)
        other = self._emit(head_fields, now=100.0)
        self.assertEqual(len(other), 1)
        self.assertEqual(other[0]["method"], "HEAD")
        self.assertEqual(self._emit(get_fields, now=101.0), [])
        rollover = self._emit(get_fields, now=200.0)
        summaries = [row for row in rollover
                     if row["event"] == "http_error_response_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertEqual(summaries[0]["method"], "GET")
        self.assertEqual(summaries[0]["count"], 2)

    def test_custom_method_flood_stays_bounded_without_raw_leak(self):
        # Hundreds of unique raw method strings normalize into the
        # bounded "__other__" category: state stays finite, no raw
        # custom method ever reaches a log line, and the catch-all
        # summary stays honestly unclassified (no method key).
        self._fill_diagnostic_tables()
        rendered = ""
        transport = {"phase": "discovery_observe", "error_class": "timeout",
                     "exception_type": "TimeoutError",
                     "host": "late.example.com", "path_class": "missing",
                     "path_depth": 1}
        for index in range(300):
            lines = self._emit_event(
                "transport_failure",
                dict(transport, method=f"CUSTOM-{index}"), now=102.0)
            rendered += json.dumps(lines)
        self.assertLessEqual(len(_HTTP_DIAG_STATE), _HTTP_DIAG_MAX_KEYS)
        self.assertLessEqual(len(_HTTP_DIAG_OVERFLOW), 16 + 21)
        self.assertNotIn("CUSTOM-", rendered)
        for index in range(_HTTP_DIAG_MAX_KEYS):
            self._emit(self._fields(host=f"fill{index}.example.com"), now=199.0)
        rollover = self._emit_event(
            "transport_failure", dict(transport, method="CUSTOM-999"),
            now=200.0)
        rendered += json.dumps(rollover)
        summaries = [row for row in rollover
                     if row["event"] == "transport_failure_summary"]
        self.assertEqual(len(summaries), 1)
        self.assertNotIn("method", summaries[0])
        self.assertNotIn("CUSTOM-", rendered)

    def test_method_lookup_explosion_never_masks_transport_error(self):
        # A get_method whose ATTRIBUTE LOOKUP raises (property) must
        # be contained exactly like a raising call: extraction maps
        # to __other__, and the original transport exception reaches
        # the caller unchanged (never replaced by the lookup error).
        from urllib.error import HTTPError

        from hunter350.safe_http import (
            OpenerDirector,
            _DiagnosticOpenerDirector,
            _request_method_label,
        )

        class ExplodingLookup:
            @property
            def get_method(self):
                raise RuntimeError("lookup boom")

        self.assertEqual(_request_method_label(ExplodingLookup()), "__other__")
        # Director level: stub only the transport boundary so
        # super().open raises before urllib inspects the request;
        # diagnostic extraction must not mask the original error.
        opener = _DiagnosticOpenerDirector()
        original = HTTPError(
            "https://late.example.com/x", 404, "Not Found", {}, None)
        with patch.object(OpenerDirector, "open", side_effect=original):
            with self.assertRaises(HTTPError) as caught:
                opener.open(ExplodingLookup())
        self.assertIs(caught.exception, original)
        failure = URLError(socket.gaierror(socket.EAI_NONAME, "x.example"))
        with patch.object(OpenerDirector, "open", side_effect=failure):
            with self.assertRaises(URLError) as caught:
                opener.open(ExplodingLookup())
        self.assertIs(caught.exception, failure)


if __name__ == "__main__":
    unittest.main()
