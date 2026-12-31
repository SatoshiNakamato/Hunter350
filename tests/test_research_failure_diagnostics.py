"""Persisted research-failure diagnostics and durable retry markers.

Regression coverage for the production reliability gap where transport
failures were wrapped in a generic ``URLError`` string and the underlying
stage/category/errno diagnostic was lost before ``record_failure``
persistence, and where retry markers could be lost across cycles when a
full state save was deferred or failed.
"""
from __future__ import annotations

import socket
import ssl
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from io import StringIO
from pathlib import Path
from typing import ClassVar
from unittest.mock import patch
from urllib.error import HTTPError, URLError

from hunter350 import autonomous
from hunter350.research_memory import ResearchMemory
from hunter350.safe_http import failure_diagnostic_fields, resolve_public_https_target
from hunter350.scope import ScopedAsset
from hunter350.surface import (
    _fetch_text,
    _surface_transport_category,
    _surface_transport_fields,
    discover_surface,
)
from hunter350.terminal import _run as terminal_run
from hunter350.terminal import run_terminal_recon
from hunter350.upstream_tools import UpstreamToolError

SECRET_HOST = "secret-target.example"
SECRET_URL = "https://secret-target.example/private?token=never-persist"


class FailureDiagnosticClassificationTests(unittest.TestCase):
    def test_urlerror_wrapped_dns_keeps_category_and_drops_hostname(self):
        fields = failure_diagnostic_fields(
            URLError(socket.gaierror(socket.EAI_NONAME, SECRET_HOST))
        )
        self.assertEqual(fields["error_class"], "dns")
        self.assertEqual(fields["exception_type"], "URLError")
        self.assertEqual(fields["cause_type"], "gaierror")
        self.assertNotIn(SECRET_HOST, str(fields))

    def test_chained_dns_cause_is_classified_through_wrapper(self):
        try:
            try:
                raise socket.gaierror(socket.EAI_NONAME, SECRET_HOST)
            except socket.gaierror as cause:
                raise URLError("Blocked unsafe destination") from cause
        except URLError as exc:
            fields = failure_diagnostic_fields(exc)
        self.assertEqual(fields["error_class"], "dns")
        self.assertNotIn(SECRET_HOST, str(fields))

    def test_resolve_target_dns_failure_survives_urlerror_wrapper(self):
        def fail(*_args, **_kwargs):
            raise socket.gaierror(socket.EAI_NONAME, f"Name or service not known: {SECRET_HOST}")

        with patch("hunter350.safe_http.socket.getaddrinfo", side_effect=fail), \
                self.assertRaises(URLError) as caught:
            resolve_public_https_target(SECRET_URL)
        fields = failure_diagnostic_fields(caught.exception)
        self.assertEqual(fields["error_class"], "dns")
        self.assertNotIn(SECRET_HOST, str(fields))
        self.assertNotIn("never-persist", str(fields))

    def test_tls_timeout_and_connection_causes_keep_categories(self):
        cases = [
            (URLError(ssl.SSLError(1, "certificate verify failed")), "tls"),
            (URLError(TimeoutError("timed out")), "timeout"),
            (URLError(ConnectionRefusedError(111, "Connection refused")), "connection"),
            (URLError(ConnectionResetError(104, "Connection reset by peer")), "connection"),
        ]
        for exc, expected in cases:
            with self.subTest(expected=expected):
                self.assertEqual(failure_diagnostic_fields(exc)["error_class"], expected)

    def test_http_response_keeps_status_without_url(self):
        fields = failure_diagnostic_fields(
            HTTPError(SECRET_URL, 403, "Forbidden", {}, None)
        )
        self.assertEqual(fields["error_class"], "http_response")
        self.assertEqual(fields["http_status"], 403)
        self.assertNotIn(SECRET_HOST, str(fields))

    def test_subprocess_timeout_and_exit_keep_returncode(self):
        timeout_fields = failure_diagnostic_fields(
            subprocess.TimeoutExpired(cmd=["/usr/bin/sleep", "x"], timeout=5)
        )
        self.assertEqual(timeout_fields["error_class"], "subprocess_timeout")
        self.assertIn("sleep", timeout_fields["detail"])

        exit_fields = failure_diagnostic_fields(
            subprocess.CalledProcessError(3, ["/usr/bin/tool"], stderr=f"failed at {SECRET_URL}")
        )
        self.assertEqual(exit_fields["error_class"], "subprocess_exit")
        self.assertEqual(exit_fields["returncode"], 3)
        self.assertNotIn(SECRET_HOST, str(exit_fields))
        self.assertNotIn("never-persist", str(exit_fields))

    def test_upstream_tool_kinds_map_to_subprocess_classes(self):
        cases = [
            (UpstreamToolError("probe timed out", kind="timeout"), "subprocess_timeout"),
            (UpstreamToolError("probe exited with status 2", kind="exit", returncode=2),
             "subprocess_exit"),
            (UpstreamToolError("probe is not installed", kind="launch"),
             "subprocess_launch"),
        ]
        for exc, expected in cases:
            with self.subTest(expected=expected):
                fields = failure_diagnostic_fields(exc)
                self.assertEqual(fields["error_class"], expected)
        exit_fields = failure_diagnostic_fields(
            UpstreamToolError("probe exited with status 2", kind="exit", returncode=2)
        )
        self.assertEqual(exit_fields["returncode"], 2)


class ResearchMemoryFailureDiagnosticTests(unittest.TestCase):
    def _memory_path(self, directory: str) -> str:
        return str(Path(directory) / "research.json")

    def test_record_failure_persists_sanitized_whitelisted_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(self._memory_path(directory))
            memory.record_failure(
                {"handle": "hcaptcha"}, "URLError",
                diagnostic={
                    "stage": "surface_discovery", "error_class": "dns",
                    "exception_type": "URLError", "cause_type": "gaierror",
                    "errno": -2, "detail": f"lookup failed for {SECRET_URL}",
                    "url": SECRET_URL, "traceback": "secret frames",
                    "error_at": "engine.py:42",
                },
            )
            row = memory.state["programs"]["hcaptcha"]
            diagnostic = row["last_failure"]
            self.assertEqual(diagnostic["stage"], "surface_discovery")
            self.assertEqual(diagnostic["error_class"], "dns")
            self.assertEqual(diagnostic["errno"], -2)
            self.assertNotIn("url", diagnostic)
            self.assertNotIn("traceback", diagnostic)
            self.assertNotIn(SECRET_HOST, str(diagnostic))
            self.assertNotIn("never-persist", str(diagnostic))

    def test_failure_marker_survives_reload_without_full_save(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._memory_path(directory)
            memory = ResearchMemory(path)
            memory.record_failure(
                {"handle": "hcaptcha"}, "URLError", base_delay_minutes=60,
                diagnostic={"stage": "surface_discovery", "error_class": "dns"},
            )
            # Deliberately no memory.save(): the journaled marker must replay.
            reloaded = ResearchMemory(path)
            info = reloaded.program_retry_info("hcaptcha")
            self.assertTrue(info["retry_pending"])
            row = reloaded.state["programs"]["hcaptcha"]
            self.assertEqual(row["failure_attempts"], 1)
            self.assertEqual(row["last_failure"]["error_class"], "dns")

    def test_malformed_persisted_counters_degrade_to_fresh_counts(self):
        # Persisted program subfields are not type-checked at load; malformed
        # counters must degrade to 0 instead of raising out of the
        # failure-recording paths.
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(self._memory_path(directory))
            for bad in ([3], {"a": 1}, "abc", None, float("inf")):
                memory.state["programs"]["hcaptcha"] = {
                    "failure_attempts": bad, "scope_count": [1], "retry_at": "",
                }
                result = memory.record_failure({"handle": "hcaptcha"}, "URLError")
                self.assertEqual(result["failure_attempts"], 1)
                self.assertEqual(memory.state["programs"]["hcaptcha"]["scope_count"], 0)
            # Well-formed digit strings keep their meaning (legacy rows).
            memory.state["programs"]["hcaptcha"] = {
                "failure_attempts": "3", "scope_count": "2", "retry_at": "",
            }
            result = memory.record_failure({"handle": "hcaptcha"}, "URLError")
            self.assertEqual(result["failure_attempts"], 4)
            self.assertEqual(memory.state["programs"]["hcaptcha"]["scope_count"], 2)
            # record_program preserve path tolerates malformed counters too.
            memory.state["programs"]["hcaptcha"] = {"failure_attempts": [2], "retry_at": ""}
            memory.record_program(
                {"handle": "hcaptcha"}, "OK", preserve_failure_backoff=True
            )
            self.assertEqual(memory.state["programs"]["hcaptcha"]["failure_attempts"], 0)

    def test_record_program_clear_journal_prevents_stale_retry_resurrection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._memory_path(directory)
            memory = ResearchMemory(path)
            program = {"handle": "hcaptcha"}
            memory.record_failure(program, "URLError", base_delay_minutes=60)
            memory.record_program(program, "SCAN_COMPLETED", 1)
            memory.save()
            reloaded = ResearchMemory(path)
            self.assertFalse(reloaded.program_retry_info("hcaptcha")["retry_pending"])

    def test_record_program_preserve_backoff_keeps_diagnostic(self):
        with tempfile.TemporaryDirectory() as directory:
            path = self._memory_path(directory)
            memory = ResearchMemory(path)
            program = {"handle": "hcaptcha"}
            memory.record_failure(
                program, "URLError",
                diagnostic={"stage": "surface_discovery", "error_class": "tls"},
            )
            memory.record_program(program, "INCOMPLETE", 0, preserve_failure_backoff=True)
            row = memory.state["programs"]["hcaptcha"]
            self.assertEqual(row["last_failure"]["error_class"], "tls")
            self.assertIn("retry_at", row)


class AutonomousFailurePersistenceTests(unittest.TestCase):
    PROGRAM: ClassVar[dict] = {
        "handle": "hcaptcha", "name": "hcaptcha", "url": "https://hcaptcha.example",
    }
    OUTCOME: ClassVar[dict] = {
        "status": "MEMORY_PRESSURE_PENDING", "error_type": "URLError",
        "error_at": "engine.py:99",
        "failure": {
            "stage": "surface_discovery", "error_class": "dns",
            "exception_type": "URLError", "cause_type": "gaierror",
        },
    }

    def _reload(self, path: str) -> ResearchMemory:
        return ResearchMemory(path)

    def test_memory_pressure_retry_survives_reload_and_blocks_selection(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            with patch.object(
                autonomous, "memory_snapshot",
                return_value={"available_mb": 0, "effective_available_mb": 0},
            ):
                result = autonomous._persist_research_failure_after_unwind(
                    memory, self.PROGRAM, dict(self.OUTCOME), 1
                )
            self.assertEqual(result["status"], "MEMORY_PRESSURE_RETRY")
            reloaded = self._reload(path)
            self.assertTrue(reloaded.program_retry_info("hcaptcha")["retry_pending"])
            row = reloaded.state["programs"]["hcaptcha"]
            self.assertEqual(row["failure_attempts"], 1)
            self.assertEqual(row["last_failure"]["error_class"], "dns")
            selected, due, _remaining = autonomous._select_due_programs(
                reloaded, [dict(self.PROGRAM)]
            )
            self.assertEqual([p["handle"] for p in due], [])
            self.assertEqual([p["handle"] for p in selected], [])

    def test_failed_first_save_does_not_double_count_backoff(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            real_save = memory.save
            calls = {"count": 0}

            def flaky_save(*args, **kwargs):
                calls["count"] += 1
                if calls["count"] == 1:
                    raise MemoryError("simulated OOM during state dump")
                return real_save(*args, **kwargs)

            outcome = {**self.OUTCOME, "status": "RESEARCH_ERROR_PENDING"}
            with patch.object(
                autonomous, "memory_snapshot",
                return_value={"available_mb": 100000, "effective_available_mb": 100000},
            ), patch.object(memory, "save", side_effect=flaky_save):
                result = autonomous._persist_research_failure_after_unwind(
                    memory, self.PROGRAM, outcome, 1
                )
            self.assertEqual(result["status"], "RETRY_SCHEDULED")
            row = memory.state["programs"]["hcaptcha"]
            self.assertEqual(row["failure_attempts"], 1)
            reloaded = self._reload(path)
            self.assertTrue(reloaded.program_retry_info("hcaptcha")["retry_pending"])
            self.assertEqual(
                reloaded.state["programs"]["hcaptcha"]["failure_attempts"], 1
            )

    def test_oserror_from_save_never_loses_retry_marker(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path)
            outcome = {**self.OUTCOME, "status": "RESEARCH_ERROR_PENDING"}
            with patch.object(memory, "save", side_effect=OSError("No space left")):
                output = StringIO()
                with redirect_stdout(output):
                    result = autonomous._persist_research_failure_after_unwind(
                        memory, self.PROGRAM, outcome, 7
                    )
            self.assertEqual(result["status"], "RETRY_SCHEDULED")
            self.assertIn("stage=surface_discovery", output.getvalue())
            self.assertIn("error_class=dns", output.getvalue())
            reloaded = self._reload(path)
            self.assertTrue(reloaded.program_retry_info("hcaptcha")["retry_pending"])


class CaptureFailureDiagnosticTests(unittest.TestCase):
    def _raise_from_fake_module(self, filename: str, error_factory: str):
        # Write the raising function into a temp file carrying the target
        # basename (e.g. engine.py) so the deepest traceback frame maps to
        # the production stage table without exec/compile.
        import importlib.util

        source = (
            "import socket\n"
            "from urllib.error import URLError\n"
            "\n"
            "def boom():\n"
            f"    raise {error_factory}\n"
        )
        with tempfile.TemporaryDirectory() as directory:
            module_path = Path(directory) / filename.rsplit("/", 1)[-1]
            module_path.write_text(source, encoding="utf-8")
            spec = importlib.util.spec_from_file_location(
                "fake_failure_stage_module", module_path
            )
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
            try:
                module.boom()
            except BaseException as exc:  # noqa: BLE001 - inspected below
                return exc
        raise AssertionError("boom did not raise")

    def test_stage_and_category_captured_before_frame_release(self):
        error = self._raise_from_fake_module(
            "hunter350/engine.py",
            "URLError(socket.gaierror(socket.EAI_NONAME, 'unresolvable'))",
        )
        diagnostic = autonomous._capture_failure_diagnostic(error)
        self.assertEqual(diagnostic["stage"], "surface_discovery")
        self.assertEqual(diagnostic["error_class"], "dns")
        self.assertEqual(diagnostic["exception_type"], "URLError")

    def test_state_persistence_stage_keeps_memory_error_classification(self):
        error = self._raise_from_fake_module(
            "hunter350/research_memory.py", "MemoryError('dump failed')"
        )
        diagnostic = autonomous._capture_failure_diagnostic(error)
        self.assertEqual(diagnostic["stage"], "state_persistence")
        self.assertNotEqual(diagnostic["error_class"], "memory_pressure")


class SurfaceTransportMarkerTests(unittest.TestCase):
    def test_fetch_text_encodes_transport_category(self):
        class FailingOpener:
            def open(self, *_args, **_kwargs):
                raise URLError(socket.gaierror(socket.EAI_NONAME, SECRET_HOST))

        with patch("hunter350.surface.safe_https_opener", return_value=FailingOpener()):
            status, text, content_type = _fetch_text("https://example.com/", timeout=1)
        self.assertIsNone(status)
        self.assertEqual(text, "")
        self.assertEqual(content_type.split(";")[0], "hunter350-transport-error=dns")
        self.assertEqual(_surface_transport_category(content_type), "dns")
        self.assertEqual(_surface_transport_fields(content_type), {
            "error_class": "dns", "cause_type": "gaierror",
            "errno": socket.EAI_NONAME, "os_error": "dns_name_not_found",
        })
        self.assertNotIn(SECRET_HOST, content_type)

    def test_fetch_text_handles_resolver_failure_during_opener_construction(self):
        def fail_resolve(*_args, **_kwargs):
            raise socket.gaierror(
                socket.EAI_NONAME, f"Name or service not known: {SECRET_HOST}"
            )

        with patch("hunter350.safe_http.socket.getaddrinfo", side_effect=fail_resolve):
            status, text, content_type = _fetch_text("https://example.com/", timeout=1)
        self.assertIsNone(status)
        self.assertEqual(text, "")
        self.assertEqual(_surface_transport_fields(content_type), {
            "error_class": "dns", "cause_type": "gaierror",
            "errno": socket.EAI_NONAME, "os_error": "dns_name_not_found",
        })
        self.assertNotIn(SECRET_HOST, content_type)

    def test_discovery_records_resolver_failure_without_raising(self):
        asset = ScopedAsset(
            identifier="https://example.com", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical", scope_reference="scope-1",
            program_handle="sample-program",
        )

        def fail_resolve(*_args, **_kwargs):
            raise socket.gaierror(
                socket.EAI_NONAME, f"Name or service not known: {SECRET_HOST}"
            )

        output = StringIO()
        with redirect_stdout(output), patch(
            "hunter350.safe_http.socket.getaddrinfo", side_effect=fail_resolve
        ):
            surface = discover_surface("https://example.com/", asset, delay=0)
        failures = surface["source_fetch_failures"]
        self.assertEqual(failures[0]["source"], "seed_html")
        self.assertEqual(failures[0]["error_class"], "dns")
        self.assertEqual(failures[0]["cause_type"], "gaierror")
        self.assertEqual(failures[0]["errno"], socket.EAI_NONAME)
        self.assertEqual(failures[0]["os_error"], "dns_name_not_found")
        self.assertNotIn(SECRET_HOST, output.getvalue() + str(failures))

    def test_discovery_records_transport_error_class(self):
        asset = ScopedAsset(
            identifier="https://example.com", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="critical", scope_reference="scope-1",
            program_handle="sample-program",
        )

        def fetch(url, *_args):
            return None, "", "hunter350-transport-error=timeout"

        with patch("hunter350.surface._fetch_text", side_effect=fetch):
            surface = discover_surface("https://example.com/", asset, delay=0)
        failures = surface["source_fetch_failures"]
        self.assertEqual(failures[0]["source"], "seed_html")
        self.assertEqual(failures[0]["error_class"], "timeout")


class TerminalToolFailureTests(unittest.TestCase):
    def test_run_distinguishes_timeout_from_launch_failure(self):
        with patch(
            "hunter350.terminal.subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd=["dig"], timeout=5),
        ):
            code, output = terminal_run(["/usr/bin/dig"], timeout=5)
        self.assertIsNone(code)
        self.assertEqual(output, "TimeoutExpired(timeout=5s)")

        with patch(
            "hunter350.terminal.subprocess.run",
            side_effect=FileNotFoundError(2, "No such file or directory"),
        ):
            code, output = terminal_run(["/usr/bin/dig"], timeout=5)
        self.assertIsNone(code)
        self.assertIn("OSError(FileNotFoundError:", output)
        self.assertIn("No such file or directory", output)

    def test_run_terminal_recon_records_tool_failures(self):
        asset = ScopedAsset(
            identifier="https://example.com/app", asset_type="URL",
            eligible_for_submission=True, eligible_for_bounty=True,
            instruction="", max_severity="high", scope_reference="scope-a",
            program_handle="sample-program",
        )
        with patch("hunter350.terminal._resolve_public",
                   return_value=(["93.184.216.34"], True)), \
             patch("hunter350.terminal._run", side_effect=[
                 (None, "TimeoutExpired(timeout=5s)"), (0, ""),
                 (0, "Protocol version: TLSv1.3\nCiphersuite: TLS_AES_128_GCM_SHA256\n"),
             ]):
            result = run_terminal_recon(
                "https://example.com/app", asset, authorization_check=lambda: True
            )
        failures = result["tool_failures"]
        self.assertEqual(failures[0]["command"], "dig A")
        self.assertIn("TimeoutExpired", failures[0]["error"])


if __name__ == "__main__":
    unittest.main()
