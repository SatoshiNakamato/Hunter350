"""Regression tests for open-redirect canary callback/Location hardening.

Network-path facts these tests are built around (verified in the code):

* The only outbound connection Hunter350 makes for this canary is to the
  in-scope target, via ``paced_request -> _request -> safe_https_opener``.
  That opener resolves the target once and pins the connection to the
  validated IP; TLS still uses the original hostname.
* The callback URL is only a parameter value inside that target request.
  Hunter350 never connects to the callback URL and never follows the
  redirect, so it cannot pin (or control) any later resolution by the
  target signer/browser. Callback *preflight* validation (separate test
  class below) only establishes that the emitted destination resolved
  exclusively to public HTTPS addresses at validation time.
* Transport-level tests therefore fake only the socket boundary
  (``getaddrinfo``, ``create_connection`` over a socketpair, and the TLS
  handshake step of ``wrap_socket``, recording ``server_hostname``).
  ``_request``, ``safe_https_opener``, the pinned handler/connection,
  ``http.client`` request/response parsing, and the no-redirect response
  processing are the real production code.
"""
import hashlib
import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest.mock import patch
from urllib.error import URLError
from urllib.parse import parse_qs, quote, urlsplit

from hunter350.autonomous_validation import (
    _request,
    _strict_redirect_location,
    _validated_callback_destination,
    run_autonomous_live_checks,
)
from hunter350.safe_http import resolve_public_https_target
from hunter350.scope import ScopedAsset

PUBLIC_IP = "93.184.216.34"

# Captured at import, before any mocking patches the shared socket module.
_REAL_GETADDRINFO = socket.getaddrinfo
_REAL_CREATE_CONNECTION = socket.create_connection


def _answer(ip, port=443):
    return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]


class CallbackPreflightValidationTests(unittest.TestCase):
    """Preflight only: no connection to the callback is made on this path.

    These tests establish which destinations may be *emitted* as the
    canary parameter value; they do not claim any connection pinning.
    """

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
                   "169.254.169.254", "192.0.2.10", "224.0.0.1",
                   "0.0.0.0", "::1"):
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
        answers_v6 = [
            *_answer(PUBLIC_IP),
            (socket.AF_INET6, socket.SOCK_STREAM, 6, "", ("::1", 443, 0, 0)),
        ]
        with patch("hunter350.safe_http.socket.getaddrinfo",
                   return_value=answers_v6):
            _destination, _host, status = _validated_callback_destination(
                "https://callback.example/{{token}}", "unit-token")
        self.assertEqual(status, "REJECTED_UNSAFE_DESTINATION")

    def test_userinfo_port_fragment_and_malformed_templates_rejected(self):
        for template in (
            "https://user@callback.example/{{token}}",
            "https://user:pass@callback.example/{{token}}",
            "https://callback.example:8443/{{token}}",
            "https://callback.example:99999/{{token}}",
            "https://callback.example/{{token}}#fragment",
            "https://callback.example/{{token}}#",
            "https://callback.example\\{{token}}",
            "https://callback.example/{{token}} ",
            "//callback.example/{{token}}",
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
    """Pure Location-shape parsing; classification also requires 3xx."""

    BASE = "https://example.com/redirect"
    HOST = "callback.example"

    def test_valid_https_location_accepted(self):
        valid, resolved = _strict_redirect_location(
            "https://callback.example/token", self.BASE, self.HOST)
        self.assertTrue(valid)
        self.assertEqual(resolved.hostname, "callback.example")
        valid, _resolved = _strict_redirect_location(
            "//callback.example/token", self.BASE, self.HOST)
        self.assertTrue(valid)

    def test_http_userinfo_port_fragment_malformed_rejected(self):
        for location in (
            "http://callback.example/token",
            "https://attacker@callback.example/token",
            "https://@callback.example/token",
            "https://callback.example:8443/token",
            "https://callback.example:99999/token",
            "https://callback.example/token#fragment",
            "https://callback.example/token#",
            "https://callback.example/to\tken",
            "https://callback.example\\token",
            "https://evil.example/token",
            "//evil.example/token",
            "https://[::1/token",
        ):
            with self.subTest(location=location):
                valid, _resolved = _strict_redirect_location(
                    location, self.BASE, self.HOST)
                self.assertFalse(valid)


class _FakeSocketTransport:
    """Socket-boundary fake driving the real production HTTP stack.

    ``getaddrinfo`` supplies controlled (optionally flipping) DNS answers,
    ``create_connection`` returns one end of a socketpair whose other end
    is served by a thread emitting canned HTTP bytes, and ``wrap_socket``
    records ``server_hostname`` and returns the socket unchanged (the TLS
    handshake itself is the only skipped step; no real egress occurs).
    """

    def __init__(self, *, target_ip=PUBLIC_IP, callback_ip=PUBLIC_IP,
                 flip_target_dns_after_connect=False):
        self.target_ip = target_ip
        self.callback_ip = callback_ip
        self.flip_target_dns_after_connect = flip_target_dns_after_connect
        self.dns_calls = []
        self.connections = []
        self.tls_hostnames = []
        self.requests = []
        self._flipped = False
        # callable(destination, token, target) -> (status, location|None)
        #                                        | "DROP" | "GARBAGE"
        self.canary_responder = None

    def getaddrinfo(self, host, port, *args, **kwargs):
        self.dns_calls.append(host)
        if host == "callback.example":
            ip = self.callback_ip
        elif host == "example.com" and self._flipped:
            ip = "10.0.0.4"
        else:
            ip = self.target_ip
        return _answer(ip, port)

    def create_connection(self, address, timeout=None, source_address=None):
        self.connections.append(address)
        if self.flip_target_dns_after_connect:
            # DNS starts returning a private address immediately after
            # the validated connection begins (rebinding attempt).
            self._flipped = True
        client, server = socket.socketpair()
        client.settimeout(timeout or 10)
        threading.Thread(target=self._serve, args=(server,),
                         daemon=True).start()
        return client

    def wrap_socket(self, sock, server_hostname=None, **kwargs):
        self.tls_hostnames.append(server_hostname)
        return sock

    def _serve(self, server):
        try:
            server.settimeout(10)
            data = b""
            while b"\r\n\r\n" not in data:
                chunk = server.recv(4096)
                if not chunk:
                    break
                data += chunk
            text = data.decode("iso-8859-1")
            self.requests.append(text)
            first_line = text.split("\r\n", 1)[0]
            parts = first_line.split(" ")
            target = parts[1] if len(parts) > 1 else ""
            destination = parse_qs(
                urlsplit(target).query).get("next", [""])[0]
            is_canary = (
                destination.startswith("https://callback.example/")
                or destination == "https://hunter350.invalid/")
            if self.canary_responder is not None and is_canary:
                token = (destination.rsplit("/", 1)[-1]
                         if destination.startswith(
                             "https://callback.example/") else "")
                outcome = self.canary_responder(destination, token, target)
                if outcome == "DROP":
                    return
                if outcome == "GARBAGE":
                    server.sendall(b"NOTHTTP AT ALL\r\n\r\n")
                    return
                status, location = outcome
            else:
                status, location = 200, None
            head = f"HTTP/1.1 {status} X\r\n".encode()
            if location is not None:
                head += f"Location: {location}\r\n".encode()
            head += b"Content-Length: 0\r\nConnection: close\r\n\r\n"
            server.sendall(head)
        except OSError:
            pass
        finally:
            try:
                server.close()
            except OSError:
                pass

    def patches(self):
        return (
            patch("hunter350.safe_http.socket.getaddrinfo",
                  side_effect=self.getaddrinfo),
            patch("hunter350.safe_http.socket.create_connection",
                  side_effect=self.create_connection),
            patch.object(ssl.SSLContext, "wrap_socket", self.wrap_socket),
        )

    def dns_count(self, host):
        return self.dns_calls.count(host)

    def canary_destinations(self):
        destinations = []
        for text in self.requests:
            target = text.split(" ")[1]
            destination = parse_qs(
                urlsplit(target).query).get("next", [""])[0]
            if (destination.startswith("https://callback.example/")
                    or destination == "https://hunter350.invalid/"):
                destinations.append(destination)
        return destinations


class RealRequestTransportTests(unittest.TestCase):
    """``_request`` (the production transport behind ``paced_request``)
    over real ``http.client`` response processing."""

    URL = ("https://example.com/redirect?next="
           + quote("https://callback.example/TOKEN123", safe=""))

    def test_request_pins_validated_ip_when_dns_flips_after_validation(self):
        transport = _FakeSocketTransport(flip_target_dns_after_connect=True)
        transport.canary_responder = (
            lambda destination, token, target: (302, destination))
        patches = transport.patches()
        with patches[0], patches[1], patches[2]:
            result = _request(self.URL)
            # The flip is real: fresh validation now rejects the target.
            with self.assertRaises(URLError):
                resolve_public_https_target("https://example.com/")
        self.assertEqual(result["status"], 302)
        self.assertEqual(result["headers"]["Location"],
                         "https://callback.example/TOKEN123")
        # The actual connection went to the validated public IP exactly
        # once and TLS used the original hostname. The target hostname
        # was resolved once for opener validation during _request (the
        # second lookup is the deliberate post-flip probe above); no
        # resolution happened at connect time.
        self.assertEqual(transport.connections, [(PUBLIC_IP, 443)])
        self.assertEqual(transport.tls_hostnames, ["example.com"])
        self.assertEqual(transport.dns_count("example.com"), 2)
        self.assertTrue(transport._flipped)

    def test_request_does_not_follow_redirect_loop(self):
        transport = _FakeSocketTransport()
        transport.canary_responder = (
            lambda destination, token, target: (302, target))
        patches = transport.patches()
        with patches[0], patches[1], patches[2]:
            result = _request(self.URL)
        self.assertEqual(result["status"], 302)
        self.assertEqual(len(transport.connections), 1)

    def test_malformed_response_is_transport_failure_not_exception(self):
        transport = _FakeSocketTransport()
        transport.canary_responder = (
            lambda destination, token, target: "GARBAGE")
        patches = transport.patches()
        with patches[0], patches[1], patches[2]:
            result = _request(self.URL)
        self.assertIsNone(result["status"])
        self.assertEqual(result["error"], "BadStatusLine")

    def test_dropped_connection_is_transport_failure(self):
        transport = _FakeSocketTransport()
        transport.canary_responder = (
            lambda destination, token, target: "DROP")
        patches = transport.patches()
        with patches[0], patches[1], patches[2]:
            result = _request(self.URL)
        self.assertIsNone(result["status"])

    def test_private_target_refused_without_connecting(self):
        transport = _FakeSocketTransport(target_ip="10.0.0.4")
        patches = transport.patches()
        with patches[0], patches[1], patches[2]:
            result = _request(self.URL)
        self.assertIsNone(result["status"])
        self.assertEqual(transport.connections, [])


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI required to generate test certificates")
class RealTlsRequestTests(unittest.TestCase):
    """``_request`` over a real TLS handshake to a loopback test server.

    The socketpair tests in this file fake the TLS handshake step; these
    do not. DNS answers and the TCP dial are substituted at the socket
    boundary (dial captured, then redirected to loopback), while the
    production opener/context perform real certificate verification for
    the original hostname (``example.com``) via an ``SSL_CERT_FILE``
    test trust store. Full opener-level coverage lives in
    ``tests/test_safe_http.py::RealCertificateVerificationTests``.
    """

    HOST = "example.com"
    URL = ("https://example.com/redirect?next="
           + quote("https://callback.example/TOKEN123", safe=""))

    @classmethod
    def setUpClass(cls):
        cls._tmpdir = tempfile.TemporaryDirectory(
            prefix="hunter350-canary-tls-tests-")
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
                "-out", path("server.csr"), "-nodes",
                "-subj", f"/CN={cls.HOST}")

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

    def _request_tls(self, cert_name):
        port, thread, sni_names, events = self._serve_once(cert_name)
        connect_addresses = []

        def fake_getaddrinfo(host, port_arg, *args, **kwargs):
            if host in ("127.0.0.1", "localhost", "::1"):
                return _REAL_GETADDRINFO(host, port_arg, *args, **kwargs)
            return _answer(PUBLIC_IP, port_arg)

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
            result = _request(self.URL)
        thread.join(10)
        self.assertFalse(thread.is_alive(), "TLS server thread did not finish")
        return result, connect_addresses, sni_names, events

    def test_request_succeeds_with_trusted_certificate_for_hostname(self):
        result, addresses, sni_names, events = self._request_tls("valid")
        self.assertEqual(result["status"], 200)
        self.assertEqual(addresses, [(PUBLIC_IP, 443)])
        self.assertEqual(sni_names, [self.HOST])
        self.assertEqual(events[0][0], "request")

    def test_request_rejects_untrusted_certificate(self):
        result, addresses, sni_names, events = self._request_tls("untrusted")
        self.assertIsNone(result["status"])
        self.assertEqual(result["error"], "URLError")
        self.assertEqual(addresses, [(PUBLIC_IP, 443)])
        self.assertEqual(sni_names, [self.HOST])
        self.assertEqual(events[0][0], "handshake_error")

    def test_request_rejects_hostname_mismatched_certificate(self):
        result, addresses, sni_names, events = self._request_tls("mismatch")
        self.assertIsNone(result["status"])
        self.assertEqual(result["error"], "URLError")
        self.assertEqual(addresses, [(PUBLIC_IP, 443)])
        self.assertEqual(sni_names, [self.HOST])
        self.assertEqual(events[0][0], "handshake_error")


class OpenRedirectCanaryRealTransportTests(unittest.TestCase):
    """Full canary pass with ``_request`` unmocked: every request goes
    through ``safe_https_opener`` over the fake socket transport."""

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

    def _run(self, responder, *, template="https://callback.example/{{token}}",
             target_ip=PUBLIC_IP, callback_ip=PUBLIC_IP):
        transport = _FakeSocketTransport(
            target_ip=target_ip, callback_ip=callback_ip)
        transport.canary_responder = responder
        patches = transport.patches()
        with patch("hunter350.autonomous_validation._current_assets",
                   return_value=[self.asset]), \
             patch("hunter350.autonomous_validation.time.sleep"), \
             patch("hunter350.autonomous_validation.ScopeAuthorizationGuard",
                   side_effect=lambda *args, **kwargs: (lambda: True)), \
             patch.dict("os.environ",
                        {"H350_SSRF_CALLBACK_URL_TEMPLATE": template or ""}), \
             patches[0], patches[1], patches[2]:
            result = run_autonomous_live_checks(
                self.program, self.scan, max_checks=20, delay=0)
        rows = [row for row in result["results"]
                if row.get("check") == "OPEN_REDIRECT_CANARY"]
        self.assertEqual(len(rows), 1, result["results"])
        return rows[0], transport, result

    def test_valid_owned_callback_signal_over_real_transport(self):
        row, transport, result = self._run(
            lambda destination, token, target: (302, destination))
        destinations = transport.canary_destinations()
        self.assertEqual(len(destinations), 1)
        token = destinations[0].rsplit("/", 1)[-1]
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
        self.assertNotIn(token, repr(row))
        self.assertNotIn(token, repr(result["results"]))
        self.assertNotIn(destinations[0], repr(row))
        # Every real outbound connection targeted the validated public
        # IP with TLS bound to the target hostname; Hunter350 never
        # connected to the callback host. The target hostname was
        # resolved once per connection (opener validation), never at
        # connect time, and the callback was preflight-resolved once.
        self.assertTrue(transport.connections)
        self.assertTrue(all(
            connection == (PUBLIC_IP, 443)
            for connection in transport.connections))
        self.assertEqual(set(transport.tls_hostnames), {"example.com"})
        self.assertEqual(transport.dns_count("example.com"),
                         len(transport.connections))
        self.assertEqual(transport.dns_count("callback.example"), 1)

    def test_rejected_callback_falls_back_to_inert_canary(self):
        row, transport, _result = self._run(
            lambda destination, token, target: (302, destination),
            callback_ip="169.254.169.254")
        self.assertEqual(transport.canary_destinations(),
                         ["https://hunter350.invalid/"])
        self.assertEqual(row["callback_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["callback_token_sha256"], "")
        self.assertEqual(row["proof_status"], "NOT_PROVEN")
        self.assertEqual(set(transport.tls_hostnames), {"example.com"})

    def test_http_callback_template_never_sent(self):
        row, transport, _result = self._run(
            lambda destination, token, target: (302, destination),
            template="http://callback.example/{{token}}")
        self.assertEqual(transport.canary_destinations(),
                         ["https://hunter350.invalid/"])
        self.assertEqual(row["callback_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")

    def test_unconfigured_canary_behavior_preserved(self):
        row, transport, _result = self._run(
            lambda destination, token, target: (302, destination),
            template="")
        self.assertEqual(transport.canary_destinations(),
                         ["https://hunter350.invalid/"])
        self.assertEqual(row["callback_validation_status"], "NOT_CONFIGURED")
        self.assertEqual(row["status"], "REDIRECT_SIGNAL")
        self.assertTrue(row["external_location"])
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["location_validation_status"],
                         "VALIDATED_EXTERNAL_DESTINATION")
        self.assertEqual(row["callback_token_sha256"], "")

    def test_unsafe_locations_rejected_over_real_transport(self):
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
                row, transport, _result = self._run(
                    lambda d, t, u, b=builder: (302, b(d, t, u)))
                self.assertEqual(len(transport.canary_destinations()), 1)
                self.assertFalse(row["redirector_destination_owned"])
                self.assertFalse(row["external_location"])
                self.assertEqual(row["status"], "NOT_OBSERVED")
                self.assertEqual(row["location_validation_status"],
                                 "REJECTED_UNSAFE_DESTINATION")
                self.assertEqual(row["callback_token_sha256"], "")
                self.assertEqual(row["proof_status"], "NOT_PROVEN")
                token = transport.canary_destinations()[0].rsplit("/", 1)[-1]
                self.assertNotIn(token, repr(row))

    def test_non_redirect_status_with_location_is_not_a_signal(self):
        row, _transport, _result = self._run(
            lambda destination, token, target: (200, destination))
        self.assertFalse(row["redirector_destination_owned"])
        self.assertFalse(row["external_location"])
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertEqual(row["location_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")

    def test_redirect_loop_is_not_followed(self):
        row, transport, _result = self._run(
            lambda destination, token, target: (302, target))
        self.assertEqual(len(transport.canary_destinations()), 1)
        self.assertFalse(row["redirects_followed"])
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["location_validation_status"],
                         "REJECTED_UNSAFE_DESTINATION")

    def test_malformed_canary_response_is_inconclusive(self):
        row, transport, _result = self._run(
            lambda destination, token, target: "GARBAGE")
        self.assertEqual(len(transport.canary_destinations()), 1)
        self.assertEqual(row["location_validation_status"],
                         "INCONCLUSIVE_NETWORK_FAILURE")
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertFalse(row["redirector_destination_owned"])
        self.assertEqual(row["callback_token_sha256"], "")

    def test_dropped_canary_response_is_inconclusive(self):
        row, transport, _result = self._run(
            lambda destination, token, target: "DROP")
        self.assertEqual(len(transport.canary_destinations()), 1)
        self.assertEqual(row["location_validation_status"],
                         "INCONCLUSIVE_NETWORK_FAILURE")
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertFalse(row["redirector_destination_owned"])

    def test_no_location_is_not_observed(self):
        row, _transport, _result = self._run(
            lambda destination, token, target: (302, None))
        self.assertEqual(row["location_validation_status"], "NOT_OBSERVED")
        self.assertEqual(row["status"], "NOT_OBSERVED")

    def test_private_target_dns_fails_closed_without_connecting(self):
        row, transport, _result = self._run(
            lambda destination, token, target: (302, destination),
            target_ip="10.0.0.4")
        self.assertEqual(transport.connections, [])
        self.assertEqual(transport.canary_destinations(), [])
        self.assertEqual(row["location_validation_status"],
                         "INCONCLUSIVE_NETWORK_FAILURE")
        self.assertEqual(row["status"], "NOT_OBSERVED")
        self.assertFalse(row["redirector_destination_owned"])


if __name__ == "__main__":
    unittest.main()
