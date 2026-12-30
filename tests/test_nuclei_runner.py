"""Scope and output-sanitization tests for the autonomous Nuclei adapter."""
import json
import os
import tempfile
import unittest
from datetime import UTC
from pathlib import Path
from unittest.mock import patch

import hunter350.nuclei_runner as runner
from hunter350.nuclei_runner import (
    _current_assets,
    _nuclei_template_root,
    _policy_rate_limit,
    _prepare_scope_safe_templates,
    _safe_targets,
    _template_is_scope_safe,
    _template_update,
    owned_interactsh_url,
    run_nuclei_batch,
)
from hunter350.scope import ScopedAsset


class NucleiRunnerTests(unittest.TestCase):
    def setUp(self):
        self.program = {
            "handle": "sample-program",
            "policy": "automated security testing is permitted",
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
        self.targets = [{
            "url": "https://example.com/api/users",
            "scope_reference": "scope-a",
        }]
        self._approval_patcher = patch.dict(os.environ, {
            "HUNTER350_AUTOMATION_APPROVED": "true",
            "HUNTER350_NUCLEI_ENABLED": "true",
            "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
        })
        self._approval_patcher.start()
        self.addCleanup(self._approval_patcher.stop)
        self._fresh_program_patcher = patch(
            "hunter350.program_library.fetch_program_details", return_value=self.program
        )
        self._fresh_program_patcher.start()
        self.addCleanup(self._fresh_program_patcher.stop)

    def _write_safe_template(self, directory, filename="safe.yaml", method="GET", tags="intrusive, xss"):
        Path(directory, filename).write_text("\n".join([
            "id: safe-template",
            "info:",
            "  name: Safe test template",
            "  author: Hunter350 tests",
            "  severity: info",
            f"  tags: {tags}",
            "http:",
            f"  - method: {method}",
            "    path:",
            '      - "{{BaseURL}}/"',
            "",
        ]), encoding="utf-8")

    def test_nuclei_runner_is_disabled_when_setting_is_absent(self):
        with (
            patch.dict(os.environ, {}, clear=True),
            patch("hunter350.nuclei_runner._safe_targets", return_value=(self.targets, [self.asset])),
            patch("hunter350.nuclei_runner.activity_policy_allows", return_value=True),
            patch("hunter350.nuclei_runner.shutil.which", return_value=None),
        ):
            result = run_nuclei_batch(self.program, self.targets)
        self.assertEqual(result["status"], "DISABLED_BY_CONFIGURATION")
        self.assertEqual(result["checks_run"], 0)

    def test_nuclei_runner_accepts_explicit_enable_values(self):
        for variable in ("HUNTER350_NUCLEI_LOCAL_ENABLED", "HUNTER350_NUCLEI_REMOTE_ENABLED"):
            for value in ("1", "true", "yes", "on"):
                with self.subTest(variable=variable, value=value), patch.dict(
                    os.environ, {"HUNTER350_NUCLEI_ENABLED": "true", variable: value}, clear=True
                ):
                    self.assertTrue(runner._nuclei_enabled())

    def test_master_nuclei_flag_does_not_replace_executor_opt_in(self):
        with patch.dict(
            os.environ, {"HUNTER350_NUCLEI_ENABLED": "true"}, clear=True
        ):
            self.assertFalse(runner._nuclei_enabled())

    def test_master_nuclei_flag_can_disable_configured_executor(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_ENABLED": "false",
            "HUNTER350_NUCLEI_REMOTE_ENABLED": "true",
        }, clear=True):
            self.assertFalse(runner._nuclei_enabled())

    def test_global_approval_env_does_not_block_policy_eligible_nuclei(self):
        with patch.dict(os.environ, {"HUNTER350_AUTOMATION_APPROVED": "false"}), \
             patch("hunter350.nuclei_runner.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.nuclei_runner._safe_targets",
                   return_value=(self.targets, [self.asset])), \
             patch("hunter350.nuclei_runner.shutil.which", return_value=None):
            result = run_nuclei_batch(self.program, self.targets)
        self.assertEqual(result["status"], "NUCLEI_BINARY_UNAVAILABLE")

    def test_out_of_scope_targets_are_dropped_before_scanner_launch(self):
        with patch("hunter350.nuclei_runner.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
             patch("hunter350.nuclei_runner.shutil.which", return_value=None):
            result = run_nuclei_batch(
                self.program,
                [{"url": "https://outside.test/api/users", "scope_reference": "scope-a"}],
            )
        self.assertEqual(result["status"], "NO_ELIGIBLE_TARGETS")
        self.assertTrue(result["coverage_complete"])

    def test_scanner_only_program_permission_keeps_scanner_assets_eligible(self):
        with (
            patch("hunter350.nuclei_runner.fetch_structured_scopes", return_value=[{"asset": "fixture"}]),
            patch("hunter350.nuclei_runner.scope_asset_from_api", return_value=self.asset),
            patch("hunter350.nuclei_runner.asset_automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
        ):
            assets = _current_assets({**self.program, "policy": "automated scanning only"})
        self.assertEqual(assets, [self.asset])

    def test_scanner_only_policy_reaches_nuclei_preflight(self):
        with (
            patch("hunter350.nuclei_runner.automation_policy_status",
                  return_value="AUTOMATED_SCANNING_ALLOWED"),
            patch("hunter350.nuclei_runner._safe_targets",
                  return_value=(self.targets, [self.asset])),
            patch("hunter350.nuclei_runner.shutil.which", return_value=None),
        ):
            result = run_nuclei_batch(
                {**self.program, "policy": "automated scanning only"}, self.targets,
            )
        self.assertEqual(result["status"], "NUCLEI_BINARY_UNAVAILABLE")

    def test_validation_cache_is_process_local_and_does_not_write_home(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as templates:
            binary = Path(home, "nuclei")
            binary.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            binary.chmod(0o755)
            runner._TEMPLATE_VALIDATION_CACHE.clear()
            # An empty staged tree needs no validation work at all: the stage is
            # complete on inspection, without invoking nuclei.
            with patch("hunter350.nuclei_runner.subprocess.run",
                       return_value=type("Result", (), {"returncode": 0})()) as validate:
                self.assertTrue(runner._validate_scope_safe_templates(
                    str(binary), Path(templates), "validation-digest", home
                ))
                self.assertTrue(runner._validate_scope_safe_templates(
                    str(binary), Path(templates), "validation-digest", home
                ))
            validate.assert_not_called()
            self.assertEqual(list(Path(home).glob(".hunter350*")), [])
            self.assertFalse(Path(home, ".hunter350").exists())

    def test_chunked_validation_makes_resumable_progress_across_calls(self):
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as staging:
            template_dir = Path(staging, "state-key", "scope-safe-templates")
            template_dir.mkdir(parents=True)
            # 26 templates with chunk size 25 (the configured minimum): the
            # first call validates 25, one template stays pending, and the
            # next call finishes the stage from persisted per-file progress.
            names = [f"t{index:03d}.yaml" for index in range(25)] + ["bad.yaml"]
            for name in names:
                (template_dir / name).write_text(
                    f"id: unique-template-{name}\n", encoding="utf-8"
                )
            binary = Path(home, "nuclei")
            binary.write_text(
                "#!/bin/sh\nstatus=0\nfor arg in \"$@\"; do\n"
                "  case \"$arg\" in\n    *bad*)\n"
                "      echo \"error while parsing template: $arg\" >&2\n"
                "      status=1 ;;\n  esac\ndone\nexit $status\n",
                encoding="utf-8",
            )
            binary.chmod(0o755)
            runner._TEMPLATE_VALIDATION_CACHE.clear()
            diagnostics = {}
            with patch.dict(os.environ, {"HUNTER350_NUCLEI_VALIDATE_CHUNK": "25"}):
                first = runner._validate_scope_safe_templates(
                    str(binary), template_dir, "digest-a", home, diagnostics
                )
            # Chunk 1 validated 24 templates and excluded the rejected bad
            # template; one template is still pending, so the stage stays
            # fail-closed until the next call completes the progress.
            self.assertFalse(first)
            self.assertEqual(diagnostics["validation_error"], "VALIDATION_IN_PROGRESS")
            self.assertEqual(diagnostics["validation_templates_excluded"], 1)
            self.assertEqual(diagnostics["validation_progress_validated"], 24)
            self.assertEqual(diagnostics["validation_progress_total"], 26)
            self.assertFalse((template_dir / "bad.yaml").exists())
            cache_dir = Path(staging) / "template-validation-cache"
            self.assertEqual(len(list(cache_dir.glob("*.json"))), 25)
            second_diags = {}
            with patch.dict(os.environ, {"HUNTER350_NUCLEI_VALIDATE_CHUNK": "25"}):
                second = runner._validate_scope_safe_templates(
                    str(binary), template_dir, "digest-a", home, second_diags
                )
            self.assertTrue(second)
            self.assertEqual(second_diags["validation_progress_validated"], 25)
            self.assertEqual(second_diags["validation_progress_total"], 25)
            for index in range(25):
                self.assertTrue((template_dir / f"t{index:03d}.yaml").exists())

    def test_container_entrypoint_keeps_shared_runtime_paths_without_nuclei_storage(self):
        entrypoint = Path(__file__).resolve().parents[1] / "docker-entrypoint.sh"
        content = entrypoint.read_text(encoding="utf-8")
        self.assertIn("export HOME=/data", content)
        self.assertIn("RUNTIME_CONFIG_DIR=/data/.config", content)
        self.assertIn("RUNTIME_CACHE_DIR=/data/.cache", content)
        self.assertIn('export XDG_CONFIG_HOME="$RUNTIME_CONFIG_DIR"', content)
        self.assertIn('export XDG_CACHE_HOME="$RUNTIME_CACHE_DIR"', content)
        self.assertNotIn("NUCLEI_VALIDATION_DIR", content)
        self.assertNotIn("/data/nuclei-templates", content)

    def test_nuclei_subprocess_environment_pins_writable_xdg_roots(self):
        from hunter350.nuclei_runner import _nuclei_process_env
        with (
            tempfile.TemporaryDirectory() as home,
            tempfile.TemporaryDirectory() as config,
            tempfile.TemporaryDirectory() as cache,
        ):
            with patch.dict(os.environ, {"XDG_CONFIG_HOME": config, "XDG_CACHE_HOME": cache}):
                env = _nuclei_process_env(home)
        self.assertEqual(env["HOME"], home)
        self.assertEqual(env["XDG_CONFIG_HOME"], config)
        self.assertEqual(env["XDG_CACHE_HOME"], cache)
        self.assertNotIn("FREEPI_API_KEY", env)
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("SMTP_APP_PASSWORD", env)
        self.assertNotIn("HUNTER350_ACCOUNT_VAULT_KEY", env)
        self.assertNotIn("H350_OWNER_TOKEN", env)
        self.assertNotIn("HTTPS_PROXY", env)
        self.assertNotIn("HTTP_PROXY", env)

    def test_nuclei_process_environment_keeps_only_resource_controls(self):
        from hunter350.nuclei_runner import _nuclei_process_env
        with tempfile.TemporaryDirectory() as home, patch.dict(os.environ, {
            "PATH": "/usr/bin", "GOMEMLIMIT": "128MiB",
            "FREEPI_API_KEY": "provider-secret", "GH_TOKEN": "github-secret",
            "SMTP_APP_PASSWORD": "mail-secret", "HTTP_PROXY": "http://proxy.invalid",
        }, clear=True):
            env = _nuclei_process_env(home)
        self.assertEqual(env["PATH"], "/usr/bin")
        self.assertEqual(env["GOMEMLIMIT"], "128MiB")
        self.assertNotIn("FREEPI_API_KEY", env)
        self.assertNotIn("GH_TOKEN", env)
        self.assertNotIn("SMTP_APP_PASSWORD", env)
        self.assertNotIn("HTTP_PROXY", env)

    def test_template_root_expands_home_and_uses_one_configured_directory(self):
        with tempfile.TemporaryDirectory() as home:
            with patch.dict(os.environ, {
                "HOME": home,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": "~/custom-nuclei-templates",
                "NUCLEI_TEMPLATES_DIR": "/unused/default-templates",
            }):
                self.assertEqual(
                    _nuclei_template_root(),
                    Path(home) / "custom-nuclei-templates",
                )

    def test_template_update_repairs_empty_inventory_even_with_fresh_marker(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as templates:
            marker = Path(home, ".hunter350", "nuclei-template-update.json")
            marker.parent.mkdir(parents=True)
            marker.write_text(json.dumps({"updated_at": int(__import__("time").time())}), encoding="utf-8")

            def update(command, **_kwargs):
                self.assertIn("-update-template-dir", command)
                destination = Path(command[command.index("-update-template-dir") + 1])
                self.assertFalse(destination.exists(), "empty bootstrap directory must be removed before Nuclei installs templates")
                destination.mkdir(parents=True, exist_ok=True)
                Path(destination, "safe.yaml").write_text("id: safe", encoding="utf-8")
                return SimpleNamespace(returncode=0)

            with patch.dict(os.environ, {
                "HOME": home, "NUCLEI_TEMPLATES_DIR": templates,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": "",
            }), patch("hunter350.nuclei_runner.subprocess.run", side_effect=update) as run:
                result = _template_update("/usr/bin/nuclei")
            self.assertEqual(result["status"], "UPDATED")
            self.assertEqual(result["templates_available"], 1)
            run.assert_called_once()

    def test_template_update_preserves_sanitized_failure_diagnostic(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as templates:
            with patch.dict(os.environ, {
                "HOME": home, "NUCLEI_TEMPLATES_DIR": templates,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": "",
            }), patch("hunter350.nuclei_runner.subprocess.run",
                     return_value=SimpleNamespace(
                         returncode=1, stdout="update failed",
                         stderr="unable to fetch https://github.com/projectdiscovery/nuclei-templates?token=secret",
                     )):
                result = _template_update("/usr/bin/nuclei")
        self.assertEqual(result["status"], "UPDATE_FAILED")
        self.assertEqual(result["returncode"], 1)
        self.assertIn("unable to fetch", result["diagnostic"])
        self.assertNotIn("token=secret", result["diagnostic"])
        self.assertIn("[URL_REDACTED]", result["diagnostic"])

    def test_template_update_does_not_mark_empty_inventory_current(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as templates:
            marker = Path(home, ".hunter350", "nuclei-template-update.json")
            marker.parent.mkdir(parents=True)
            previous_updated_at = int(__import__("time").time())
            marker.write_text(json.dumps({"updated_at": previous_updated_at}), encoding="utf-8")
            with patch.dict(os.environ, {
                "HOME": home, "NUCLEI_TEMPLATES_DIR": templates,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": "",
            }), patch("hunter350.nuclei_runner.subprocess.run",
                     return_value=SimpleNamespace(returncode=0)) as run:
                result = _template_update("/usr/bin/nuclei")
            self.assertEqual(result["status"], "UPDATE_EMPTY")
            self.assertEqual(result["templates_available"], 0)
            run.assert_called_once()
            self.assertEqual(json.loads(marker.read_text(encoding="utf-8"))["updated_at"],
                             previous_updated_at)

    def test_policy_rate_limit_includes_stricter_asset_instruction(self):
        self.assertEqual(
            _policy_rate_limit("Maximum 5 requests per second", 10, "1 request per minute"),
            (1, "1m"),
        )

    def test_policy_rate_limit_honors_per_n_seconds_and_per_minute(self):
        from hunter350.nuclei_runner import _policy_rate_limit
        self.assertEqual(_policy_rate_limit("no more than 1 request every 5 seconds", 10), (1, "5s"))
        self.assertEqual(_policy_rate_limit("maximum 10 requests per minute", 10), (10, "1m"))
        self.assertEqual(_policy_rate_limit("limit 2 req/s", 10), (2, "1s"))
        self.assertEqual(_policy_rate_limit("maximum 20 requests per 10 seconds", 10), (20, "10s"))
        self.assertEqual(_policy_rate_limit("1 request every 0 seconds", 10), (1, "1s"))
        self.assertEqual(_policy_rate_limit("automated testing allowed", 10), (10, "1s"))

    def test_query_parameter_targets_are_kept_for_dast_fuzzing(self):
        with patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]):
            rows, _ = _safe_targets(self.program, [{
                "url": "https://example.com/search?q=marker",
                "scope_reference": "scope-a",
            }])
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["url"], "https://example.com/search?q=marker")

    def test_missing_binary_is_reported_without_claiming_a_scan(self):
        with patch("hunter350.nuclei_runner.automation_policy_status",
                   return_value="AUTOMATION_ALLOWED"), \
             patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
             patch("hunter350.nuclei_runner.shutil.which", return_value=None):
            result = run_nuclei_batch(self.program, self.targets)
        self.assertEqual(result["status"], "NUCLEI_BINARY_UNAVAILABLE")
        self.assertFalse(result["coverage_complete"])
        self.assertEqual(result["processed_endpoints"], 0)

    def test_template_filter_reports_why_templates_were_rejected(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as destination:
            Path(source, "dns.yaml").write_text(chr(10).join([
                "id: dns-test", "info:", "  name: DNS test", "  severity: info",
                "dns:", "  - name: \"{{FQDN}}\"",
            ]) + chr(10), encoding="utf-8")
            diagnostics = {}
            accepted = _prepare_scope_safe_templates(
                Path(source), Path(destination), owned_oast=False,
                asset=self.asset, diagnostics=diagnostics,
            )
        self.assertEqual(accepted, 0)
        self.assertEqual(diagnostics["templates_discovered"], 1)
        self.assertEqual(diagnostics["templates_rejected"], 1)
        self.assertEqual(diagnostics["template_filter"]["non_http_protocol"], 1)

    def test_template_preflight_allows_scope_bound_query_dast_and_read_only_graphql(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as destination:
            self._write_safe_template(source, "safe.yaml", "GET", "intrusive, xss")
            self._write_safe_template(source, "head.yaml", "HEAD", "intrusive, xss")
            self._write_safe_template(source, "options.yaml", "OPTIONS", "intrusive, xss")
            self._write_safe_template(source, "post.yaml", "POST", "intrusive, xss")
            self._write_safe_template(source, "patch.yaml", "PATCH", "intrusive, xss")
            self._write_safe_template(source, "put.yaml", "PUT", "intrusive, xss")
            self._write_safe_template(source, "dos.yaml", "GET", "dos, intrusive")
            self._write_safe_template(source, "fuzz-tag.yaml", "GET", "fuzz, intrusive")
            self._write_safe_template(source, "delete.yaml", "DELETE", "intrusive, xss")
            Path(source, "external.yaml").write_text("\n".join([
                "id: external", "info:", "  name: External host", "  author: test",
                "  severity: info", "  tags: misconfig", "http:",
                "  - method: GET", "    path:", '      - "https://outside.example/"',
            ]), encoding="utf-8")
            Path(source, "safe-raw.yaml").write_text("""id: safe-raw
info:
  name: Single safe raw request
  author: test
  severity: info
  tags: intrusive,xss
http:
  - raw:
      - |-
        GET / HTTP/1.1
        Host: {{Hostname}}
""", encoding="utf-8")
            Path(source, "unsafe-raw.yaml").write_text("""id: unsafe-raw
info:
  name: Unsafe raw request
  author: test
  severity: info
  tags: unsafe,intrusive
unsafe: true
http:
  - raw:
      - |-
        GET / HTTP/1.1
        Host: {{Hostname}}
""", encoding="utf-8")
            Path(source, "fuzzing.yaml").write_text("""id: fuzzing
info:
  name: Expanded fuzzing request
  author: test
  severity: info
  tags: intrusive,xss
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    fuzzing:
      - part: query
        type: replace
        fuzz: ["a", "b", "c"]
""", encoding="utf-8")
            Path(source, "payloads.yaml").write_text("""id: payloads
info:
  name: Expanded payload list
  author: test
  severity: info
  tags: intrusive,xss
payloads:
  value: ["a", "b", "c"]
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
""", encoding="utf-8")
            Path(source, "graphql-readonly.yaml").write_text("""id: graphql-readonly
info:
  name: Read-only GraphQL typename
  author: test
  severity: info
  tags: graphql,intrusive
http:
  - method: POST
    path:
      - "{{BaseURL}}/graphql"
    headers:
      Content-Type: application/json
    body: '{"query":"query Hunter350Probe { __typename }"}'
""", encoding="utf-8")
            Path(source, "graphql-mutation.yaml").write_text("""id: graphql-mutation
info:
  name: GraphQL mutation
  author: test
  severity: info
  tags: graphql,intrusive
http:
  - method: POST
    path:
      - "{{BaseURL}}/graphql"
    headers:
      Content-Type: application/json
    body: '{"query":"mutation { deleteAccount }"}'
""", encoding="utf-8")
            Path(source, "unsafe-payloads.yaml").write_text("""id: unsafe-payloads
info:
  name: Time-delay payload
  author: test
  severity: info
  tags: fuzz,intrusive
payloads:
  value: ["{{BaseURL}}/?q=sleep(10)"]
http:
  - method: GET
    path:
      - "{{BaseURL}}/?q={{value}}"
""", encoding="utf-8")
            Path(source, "pipelined-raw.yaml").write_text("""id: pipelined-raw
info:
  name: Multiple raw requests
  author: test
  severity: info
  tags: intrusive,xss
http:
  - raw:
      - |-
        GET / HTTP/1.1
        Host: {{Hostname}}
        GET /second HTTP/1.1
        Host: {{Hostname}}
""", encoding="utf-8")
            count = _prepare_scope_safe_templates(
                Path(source), Path(destination), owned_oast=False, asset=self.asset,
            )
            self.assertEqual(count, 8)
            for name in ("safe.yaml", "head.yaml", "options.yaml", "safe-raw.yaml", "fuzz-tag.yaml", "fuzzing.yaml", "payloads.yaml", "graphql-readonly.yaml"):
                self.assertTrue(Path(destination, name).exists())
            for name in ("post.yaml", "patch.yaml", "put.yaml", "dos.yaml", "delete.yaml",
                         "external.yaml", "unsafe-raw.yaml", "graphql-mutation.yaml",
                         "unsafe-payloads.yaml", "pipelined-raw.yaml"):
                self.assertFalse(Path(destination, name).exists())

    def test_referenced_payload_files_are_checked_and_staged_recursively(self):
        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as destination:
            payload_dir = Path(source, "payloads")
            payload_dir.mkdir()
            safe_payload = payload_dir / "safe.txt"
            safe_payload.write_text("plain-marker\nsecond-marker\n", encoding="utf-8")
            unsafe_payload = payload_dir / "unsafe.txt"
            unsafe_payload.write_text("plain-marker\nsleep(10)\n", encoding="utf-8")
            template = Path(source, "safe-dast.yaml")
            template.write_text("""id: file-backed-dast
info:
  name: File-backed query DAST
  author: test
  severity: info
  tags: fuzz,intrusive
payloads:
  value: payloads/safe.txt
http:
  - method: GET
    path:
      - "{{BaseURL}}/?q={{value}}"
""", encoding="utf-8")
            unsafe_template = Path(source, "unsafe-dast.yaml")
            unsafe_template.write_text("""id: unsafe-file-backed-dast
info:
  name: Unsafe file-backed query DAST
  author: test
  severity: info
  tags: fuzz,intrusive
payloads:
  value: payloads/unsafe.txt
http:
  - method: GET
    path:
      - "{{BaseURL}}/?q={{value}}"
""", encoding="utf-8")
            count = _prepare_scope_safe_templates(
                Path(source), Path(destination), owned_oast=False, asset=self.asset,
            )
            self.assertEqual(count, 1)
            self.assertTrue(Path(destination, "safe-dast.yaml").exists())
            self.assertTrue(Path(destination, "payloads", "safe.txt").exists())
            self.assertFalse(Path(destination, "unsafe-dast.yaml").exists())

    def test_http_pipelining_templates_are_rejected_to_prevent_request_bursts(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "pipeline.yaml")
            path.write_text("""id: scoped-pipeline
info:
  name: Scoped HTTP pipeline check
  author: test
  severity: info
  tags: intrusive,xss
http:
  - method: GET
    pipeline: true
    path:
      - "{{BaseURL}}/"
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(path, owned_oast=False, asset=self.asset))
    def test_templates_cannot_override_the_program_user_agent(self):
        with tempfile.TemporaryDirectory() as directory:
            headers_template = Path(directory, "custom-header.yaml")
            headers_template.write_text("""id: custom-header
info:
  name: Custom User-Agent header
  author: test
  severity: info
  tags: intrusive,xss
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    headers:
      User-Agent: UnapprovedAgent/1.0
""", encoding="utf-8")
            raw_template = Path(directory, "custom-raw-header.yaml")
            raw_template.write_text("""id: custom-raw-header
info:
  name: Custom raw User-Agent header
  author: test
  severity: info
  tags: intrusive,xss
http:
  - method: GET
    raw:
      - |-
        GET / HTTP/1.1
        Host: {{Hostname}}
        User-Agent: UnapprovedAgent/1.0
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(
                headers_template, owned_oast=False, asset=self.asset,
            ))
            self.assertFalse(_template_is_scope_safe(
                raw_template, owned_oast=False, asset=self.asset,
            ))
    def test_state_changing_webdav_methods_remain_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "purge.yaml")
            path.write_text("""id: purge
info:
  name: Purge request
  author: test
  severity: info
  tags: intrusive
http:
  - method: PURGE
    path:
      - "{{BaseURL}}/"
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(path, owned_oast=False))

    def test_yaml_preflight_rejects_external_host_override_and_mixed_protocols(self):
        with tempfile.TemporaryDirectory() as directory:
            external_host = Path(directory, "external-host.yaml")
            external_host.write_text("""id: external-host
info:
  name: External host override
  author: test
  severity: info
  tags: intrusive
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    headers:
      Host: attacker.example
""", encoding="utf-8")
            mixed = Path(directory, "mixed.yaml")
            mixed.write_text("""id: mixed
info:
  name: Mixed protocols
  author: test
  severity: info
  tags: xss
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
dns:
  - name: "{{Hostname}}"
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(external_host, owned_oast=False))
            self.assertFalse(_template_is_scope_safe(mixed, owned_oast=False))

    def test_yaml_preflight_keeps_oast_only_with_owned_server(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "oast.yaml")
            path.write_text("""id: oast-check
info:
  name: OAST check
  author: test
  severity: info
  tags: oast,intrusive
http:
  - method: GET
    path:
      - "{{BaseURL}}/?callback={{interactsh-url}}"
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(path, owned_oast=False))
            self.assertTrue(_template_is_scope_safe(path, owned_oast=True))

    def test_url_path_scope_filters_template_requests_without_blocking_domain_scopes(self):
        scoped_url = ScopedAsset(
            identifier="https://example.com/app",
            asset_type="URL",
            eligible_for_submission=True,
            eligible_for_bounty=False,
            instruction="",
            max_severity="critical",
            scope_reference="url-path-scope",
            program_handle="sample-program",
        )
        with tempfile.TemporaryDirectory() as directory:
            root_escape = Path(directory, "root-escape.yaml")
            root_escape.write_text("""id: root-escape
info:
  name: root escape
  author: test
  severity: info
  tags: intrusive
http:
  - method: GET
    path:
      - "/admin"
""", encoding="utf-8")
            scoped_path = Path(directory, "scoped-path.yaml")
            scoped_path.write_text("""id: scoped-path
info:
  name: scoped path
  author: test
  severity: info
  tags: intrusive
http:
  - method: GET
    path:
      - "/app/admin"
""", encoding="utf-8")
            base_traversal = Path(directory, "base-traversal.yaml")
            base_traversal.write_text("""id: base-traversal
info:
  name: base traversal
  author: test
  severity: info
  tags: intrusive
http:
  - method: GET
    path:
      - "{{BaseURL}}/../admin"
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(root_escape, owned_oast=False, asset=scoped_url))
            self.assertTrue(_template_is_scope_safe(scoped_path, owned_oast=False, asset=scoped_url))
            self.assertFalse(_template_is_scope_safe(base_traversal, owned_oast=False, asset=scoped_url))

    def test_raw_pipelining_and_unsafe_templates_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            safe = Path(directory, "safe-pipeline.yaml")
            safe.write_text("""id: safe-pipeline
info:
  name: safe pipeline
  author: test
  severity: info
  tags: intrusive,unsafe
unsafe: true
http:
  - raw:
      - |-
        GET / HTTP/1.1
        Host: {{Hostname}}

        POST /probe HTTP/1.1
        Host: {{Hostname}}
""", encoding="utf-8")
            dangerous = Path(directory, "dangerous-pipeline.yaml")
            dangerous.write_text("""id: dangerous-pipeline
info:
  name: dangerous pipeline
  author: test
  severity: info
  tags: intrusive,unsafe
unsafe: true
http:
  - raw:
      - |-
        GET / HTTP/1.1
        Host: {{Hostname}}

        DELETE /account HTTP/1.1
        Host: {{Hostname}}
""", encoding="utf-8")
            escaped_oast = Path(directory, "escaped-oast.yaml")
            escaped_oast.write_text("""id: escaped-oast
info:
  name: escaped oast
  author: test
  severity: info
  tags: oast,intrusive
http:
  - method: GET
    path:
      - "https://{{interactsh-url}}.attacker.example/"
""", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(safe, owned_oast=False))
            self.assertFalse(_template_is_scope_safe(dangerous, owned_oast=False))
            self.assertFalse(_template_is_scope_safe(escaped_oast, owned_oast=True))

    def test_baseurl_query_can_contain_external_url_without_changing_request_authority(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "redirect-param.yaml")
            path.write_text("""id: redirect-param
info:
  name: target-local redirect parameter
  author: test
  severity: info
  tags: intrusive
http:
  - method: GET
    path:
      - "{{BaseURL}}/?next=https://outside.example/"
""", encoding="utf-8")
            self.assertTrue(_template_is_scope_safe(path, owned_oast=False))
    def test_private_ip_literal_is_allowed_only_when_exact_url_is_scoped(self):
        private_asset = ScopedAsset(
            identifier="http://10.20.30.40/",
            asset_type="URL", eligible_for_submission=True,
            eligible_for_bounty=False, instruction="", max_severity="critical",
            scope_reference="private-scope", program_handle="sample-program",
        )
        with patch("hunter350.nuclei_runner._current_assets", return_value=[private_asset]):
            rows, _ = _safe_targets(self.program, [{
                "url": "http://10.20.30.40/admin", "scope_reference": "private-scope",
            }])
        self.assertEqual(rows, [{
            "url": "http://10.20.30.40/admin", "scope_reference": "private-scope",
        }])

    def test_private_ip_is_scanned_alone_without_broadening_other_targets(self):
        private_asset = ScopedAsset(
            identifier="http://10.20.30.40/",
            asset_type="URL", eligible_for_submission=True,
            eligible_for_bounty=False, instruction="", max_severity="critical",
            scope_reference="private-scope", program_handle="sample-program",
        )
        assets = [private_asset, self.asset]
        runs = []

        def fake_popen(command, **kwargs):
            target_file = Path(command[command.index("-l") + 1])
            run = {
                "targets": target_file.read_text(encoding="utf-8").splitlines(),
                "command": command,
            }
            runs.append(run)
            Path(command[command.index("-output") + 1]).write_text("", encoding="utf-8")
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()

        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory)
            env = {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
            }
            with (
                patch.dict(os.environ, env, clear=False),
                patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_ALLOWED"),
                patch("hunter350.nuclei_runner._current_assets", return_value=assets),
                patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"),
                patch("hunter350.nuclei_runner._template_update", return_value={"status": "CURRENT"}),
                patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True),
                patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen),
            ):
                outcome = run_nuclei_batch(
                    self.program,
                    [
                        {"url": "http://10.20.30.40/admin", "scope_reference": "private-scope"},
                        {"url": "https://example.com/api/users", "scope_reference": "scope-a"},
                    ],
                    max_targets=2,
                )
                self.assertFalse(outcome["coverage_complete"])
                self.assertEqual(outcome["next_offset"], 1)
                next_outcome = run_nuclei_batch(
                    self.program,
                    [
                        {"url": "http://10.20.30.40/admin", "scope_reference": "private-scope"},
                        {"url": "https://example.com/api/users", "scope_reference": "scope-a"},
                    ],
                    start_offset=outcome["next_offset"],
                    cursor_digest=outcome["inventory_digest"],
                    max_targets=2,
                )

        self.assertNotIn("-restrict-local-network-access", runs[0]["command"])
        self.assertEqual(runs[0]["targets"], ["http://10.20.30.40/admin"])
        self.assertIn("-restrict-local-network-access", runs[1]["command"])
        self.assertEqual(runs[1]["targets"], ["https://example.com/api/users"])
        self.assertTrue(next_outcome["coverage_complete"])

    def test_loopback_and_link_local_targets_remain_blocked(self):
        for url in ("http://127.0.0.1/admin", "http://169.254.169.254/latest/meta-data"):
            asset = ScopedAsset(
                identifier=url, asset_type="URL", eligible_for_submission=True,
                eligible_for_bounty=False, instruction="", max_severity="critical",
                scope_reference="private-scope", program_handle="sample-program",
            )
            with patch("hunter350.nuclei_runner._current_assets", return_value=[asset]):
                rows, _ = _safe_targets(self.program, [{
                    "url": url, "scope_reference": "private-scope",
                }])
            self.assertEqual(rows, [])

    def test_malformed_yaml_template_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory, "broken.yaml")
            path.write_text("id: [broken", encoding="utf-8")
            self.assertFalse(_template_is_scope_safe(path, owned_oast=False))

    def test_oast_url_requires_explicit_owned_server_declaration(self):
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_INTERACTSH_URL": "https://oast.example.net",
            "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
        }, clear=False):
            self.assertEqual(owned_interactsh_url(), "")
        with patch.dict(os.environ, {
            "HUNTER350_NUCLEI_INTERACTSH_URL": "https://oast.example.net",
            "HUNTER350_NUCLEI_INTERACTSH_OWNED": "true",
        }, clear=False):
            self.assertEqual(owned_interactsh_url(), "https://oast.example.net")

    def test_explicit_program_rate_limit_overrides_configured_rate(self):
        def fake_popen(command, **kwargs):
            output = Path(command[command.index("-output") + 1])
            output.write_text("", encoding="utf-8")
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()

        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory)
            env = {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_RATE_LIMIT": "20",
                "HUNTER350_NUCLEI_CONCURRENCY": "3",
                "HUNTER350_NUCLEI_BULK_SIZE": "2",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
            }
            program = dict(self.program, policy="Automated testing allowed; maximum 2 requests per second.")
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT", "updated_at": 1}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen) as runner:
                run_nuclei_batch(program, self.targets, max_targets=1)
                command = runner.call_args.args[0]
        self.assertEqual(command[command.index("-rate-limit") + 1], "2")
        self.assertEqual(command[command.index("-rate-limit-duration") + 1], "1s")
        self.assertEqual(command[command.index("-concurrency") + 1], "3")
        self.assertEqual(command[command.index("-bulk-size") + 1], "2")

    def test_program_per_minute_limit_is_enforced(self):
        self.assertEqual(_policy_rate_limit("Maximum 12 requests per minute", 5), (12, "1m"))

    def test_template_validation_failure_keeps_target_page_pending(self):
        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory)
            with patch.dict(os.environ, {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
            }, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT", "updated_at": 1}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates",
                       return_value=False), \
                 patch("hunter350.nuclei_runner.subprocess.Popen") as runner:
                outcome = run_nuclei_batch(self.program, self.targets, max_targets=1)
        self.assertEqual(outcome["status"], "NUCLEI_TEMPLATE_VALIDATION_FAILED")
        self.assertFalse(outcome["coverage_complete"])
        self.assertEqual(outcome["next_offset"], 0)
        runner.assert_not_called()

    def test_network_errors_do_not_acknowledge_nuclei_target_page(self):
        class Process:
            returncode = 0
            def __init__(self, command, **kwargs):
                self.command = command
                Path(command[command.index("-output") + 1]).write_text("", encoding="utf-8")
            def communicate(self, timeout=None):
                return "", "dial tcp example.com:443: i/o timeout"

        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory)
            with patch.dict(os.environ, {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
            }, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT", "updated_at": 1}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=Process):
                outcome = run_nuclei_batch(self.program, self.targets, start_offset=0, max_targets=1)
        self.assertEqual(outcome["status"], "NUCLEI_INCOMPLETE_NETWORK_ERRORS")
        self.assertFalse(outcome["coverage_complete"])
        self.assertEqual(outcome["next_offset"], 0)

    def test_scanner_uses_owned_oast_and_sanitizes_template_matches(self):
        def fake_popen(command, **kwargs):
            output = Path(command[command.index("-output") + 1])
            output.write_text(json.dumps({
                "template-id": "test-template",
                "matched-at": "https://example.com/api/users",
                "matcher-name": "confirmed",
                "info": {"name": "Test match", "severity": "medium",
                         "tags": ["intrusive", "xss"]},
                "extracted-results": ["SECRET-MUST-NOT-BE-RETAINED"],
            }), encoding="utf-8")
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()

        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory, "safe.yaml", "GET", "intrusive, xss")
            self._write_safe_template(template_directory, "unsafe-post.yaml", "POST", "test")
            env = {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_RATE_LIMIT": "1",
                "HUNTER350_NUCLEI_REQUEST_TIMEOUT": "8",
                "HUNTER350_NUCLEI_PROCESS_TIMEOUT": "600",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "https://oast.example.net",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_TOKEN": "owned-token",
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT", "updated_at": 1}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen) as runner:
                result = run_nuclei_batch(self.program, self.targets, max_targets=1)
                command = runner.call_args.args[0]

        self.assertIn("-H", command)
        self.assertTrue(any(value.startswith("User-Agent: ") for value in command))
        self.assertIn("-dast", command)
        self.assertNotIn("-fuzz-aggression", command)
        self.assertIn("-disable-redirects", command)
        self.assertIn("-restrict-local-network-access", command)
        self.assertIn("-resume", command)
        self.assertIn("-include-templates", command)
        self.assertNotIn("-include-tags", command)
        self.assertIn("-exclude-tags", command)
        self.assertIn("dos,denial-of-service,stress,flood,load-test,bruteforce,brute-force,password-spray,destructive,credential-stuffing", command)
        self.assertIn("-interactsh-server", command)
        self.assertIn("https://oast.example.net", command)
        self.assertNotIn("owned-token", json.dumps(result))
        self.assertEqual(len(result["results"]), 1)
        row = result["results"][0]
        self.assertEqual(row["status"], "MATCH_REQUIRES_INDEPENDENT_VALIDATION")
        self.assertEqual(row["tags"], ["intrusive", "xss"])
        self.assertNotIn("extracted-results", row)
        self.assertNotIn("SECRET-MUST-NOT-BE-RETAINED", json.dumps(row))
        self.assertFalse(row["raw_response_retained"])


    def test_timeout_saves_resume_state_and_keeps_same_page_offset(self):
        with tempfile.TemporaryDirectory() as template_directory, tempfile.TemporaryDirectory() as home:
            self._write_safe_template(template_directory)
            env = {
                "HOME": home,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_PROCESS_TIMEOUT": "60",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
            }
            class Interrupted:
                returncode = 1
                def __init__(self, command):
                    self.resume_path = Path(command[command.index("-resume") + 1])
                    self.calls = 0
                def communicate(self, timeout=None):
                    self.calls += 1
                    if self.calls == 1:
                        raise __import__("subprocess").TimeoutExpired("nuclei", timeout)
                    return ("", "")
                def send_signal(self, sig):
                    self.resume_path.write_text("resume-state", encoding="utf-8")
                def kill(self):
                    pass
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT", "updated_at": 1}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen",
                       side_effect=lambda command, **kwargs: Interrupted(command)), \
                 patch("hunter350.nuclei_runner.time.monotonic", side_effect=[0, 61]):
                result = run_nuclei_batch(self.program, self.targets, start_offset=0, max_targets=1)
            self.assertEqual(result["status"], "NUCLEI_INTERRUPTED_RESUMABLE")
            self.assertTrue(result["resume_state_saved"])
            self.assertEqual(result["returncode"], 1)
            self.assertEqual(result["error_diagnostic"], "")
            self.assertEqual(result["next_offset"], 0)
            self.assertFalse(result["coverage_complete"])

    def test_completed_nuclei_inventory_is_rescanned_after_refresh_interval(self):
        from datetime import datetime, timedelta

        from hunter350.autonomous import _run_resumable_nuclei

        class Memory:
            def __init__(self, cursor):
                self.cursor = cursor
                self.saved = None
            def work_cursor_for(self, handle, phase):
                return dict(self.cursor)
            def set_work_cursor(self, *args, **kwargs):
                self.saved = (args, kwargs)

        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [{"url": "https://example.com/api"}]},
        }]}
        target_digest = __import__("hashlib").sha256(
            b"scope-a|https://example.com/api"
        ).hexdigest()
        memory = Memory({
            "inventory_digest": "old-scan-digest", "next_offset": 0,
            "cycle_complete": True,
            "updated_at": (datetime.now(UTC) - timedelta(days=2)).isoformat(),
        })
        completed = {
            "status": "COMPLETED", "results": [], "checks_run": 1,
            "candidate_endpoints": 1, "processed_endpoints": 1,
            "next_offset": 0, "inventory_digest": target_digest,
            "cycle_complete": True, "coverage_complete": True,
        }
        with patch("hunter350.autonomous.nuclei_template_fingerprint",
                   return_value={"status": "READY", "digest": "template-v2"}), \
             patch("hunter350.autonomous.nuclei_scope_fingerprint",
                   return_value={"digest": "scope-v2", "eligible_assets": 1}), \
             patch("hunter350.autonomous.run_nuclei_batch", return_value=completed) as run:
            outcome = _run_resumable_nuclei(memory, self.program, scan, max_targets=1)
        run.assert_called_once()
        self.assertEqual(outcome["status"], "COMPLETED")
        self.assertIsNotNone(memory.saved)
        self.assertTrue(memory.saved[1]["cycle_complete"])

    def test_unchanged_recent_nuclei_inventory_is_skipped_until_refresh_due(self):
        from datetime import datetime

        from hunter350.autonomous import _run_resumable_nuclei

        class Memory:
            def __init__(self, cursor):
                self.cursor = cursor
            def work_cursor_for(self, handle, phase):
                return dict(self.cursor)
            def set_work_cursor(self, *args, **kwargs):
                raise AssertionError("recent completed scan should not be rewritten")

        scan = {"observations": [{
            "scope_reference": "scope-a",
            "surface_manifest": {"endpoints": [{"url": "https://example.com/api"}]},
        }]}
        target_digest = __import__("hashlib").sha256(
            b"scope-a|https://example.com/api"
        ).hexdigest()
        template_digest = "template-v1"
        oast_digest = __import__("hashlib").sha256(b"|").hexdigest()
        scan_digest = __import__("hashlib").sha256(
            (target_digest + "|" + template_digest + "|scope-v1|" + oast_digest).encode()
        ).hexdigest()
        memory = Memory({
            "inventory_digest": scan_digest, "next_offset": 0,
            "cycle_complete": True,
            "updated_at": datetime.now(UTC).isoformat(),
        })
        with patch("hunter350.autonomous.nuclei_template_fingerprint",
                   return_value={"status": "READY", "digest": template_digest}), \
             patch("hunter350.autonomous.nuclei_scope_fingerprint",
                   return_value={"digest": "scope-v1", "eligible_assets": 1}), \
             patch("hunter350.autonomous.run_nuclei_batch") as run:
            outcome = _run_resumable_nuclei(memory, self.program, scan, max_targets=1)
        run.assert_not_called()
        self.assertEqual(outcome["status"], "INVENTORY_ALREADY_SCANNED")

    def test_raw_nuclei_output_is_sanitized_before_persistent_storage(self):
        from hunter350.nuclei_runner import _append_sanitized_nuclei_output
        with tempfile.TemporaryDirectory() as directory:
            raw = Path(directory, "raw.jsonl")
            safe = Path(directory, "safe.jsonl")
            raw.write_text(json.dumps({
                "template-id": "example-check",
                "matched-at": "https://example.com/",
                "matcher-name": "confirmed",
                "info": {"name": "Example", "severity": "high", "tags": ["xss"]},
                "extracted-results": ["secret-value"],
                "request": "GET / HTTP/1.1",
                "response": "private response body",
            }) + "\n", encoding="utf-8")
            self.assertEqual(_append_sanitized_nuclei_output(raw, safe), 1)
            persisted = safe.read_text(encoding="utf-8")
            self.assertIn("example-check", persisted)
            self.assertNotIn("secret-value", persisted)
            self.assertNotIn("private response body", persisted)
            self.assertNotIn('"request"', persisted)
            self.assertFalse(raw.exists())

    def test_scope_revocation_interrupts_a_running_nuclei_process(self):
        import subprocess
        calls = {"count": 0, "signals": 0}

        def current_assets(_program):
            calls["count"] += 1
            return [self.asset] if calls["count"] <= 2 else []

        class Interrupted:
            returncode = -2
            def __init__(self, command, **kwargs):
                Path(command[command.index("-output") + 1]).write_text("", encoding="utf-8")
                self.communications = 0
            def communicate(self, timeout=None):
                self.communications += 1
                if self.communications == 1:
                    raise subprocess.TimeoutExpired("nuclei", timeout)
                return "", ""
            def send_signal(self, _sig):
                calls["signals"] += 1
            def kill(self):
                raise AssertionError("Nuclei should stop after SIGINT")

        with tempfile.TemporaryDirectory() as template_directory, tempfile.TemporaryDirectory() as home:
            self._write_safe_template(template_directory)
            env = {
                "HOME": home,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_PROCESS_TIMEOUT": "60",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", side_effect=current_assets), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT"}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=Interrupted):
                outcome = run_nuclei_batch(self.program, self.targets, max_targets=1)

        self.assertEqual(outcome["status"], "NUCLEI_SCOPE_CHANGED_DURING_SCAN")
        self.assertTrue(outcome["scan_terminated"])
        self.assertEqual(calls["signals"], 1)
        self.assertFalse(outcome["coverage_complete"])

    def test_scope_is_rechecked_after_scan_before_matches_are_retained(self):
        calls = {"count": 0}
        def current_assets(_program):
            calls["count"] += 1
            return [self.asset] if calls["count"] <= 2 else []
        def fake_popen(command, **kwargs):
            Path(command[command.index("-output") + 1]).write_text("", encoding="utf-8")
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()
        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory)
            env = {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", side_effect=current_assets), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update", return_value={"status": "CURRENT"}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen):
                outcome = run_nuclei_batch(self.program, self.targets, max_targets=1)
        self.assertEqual(outcome["status"], "NUCLEI_SCOPE_CHANGED_DURING_SCAN")
        self.assertFalse(outcome["coverage_complete"])
        self.assertEqual(outcome["next_offset"], 0)

    def test_public_interactsh_is_not_used_without_owned_server(self):
        def fake_popen(command, **kwargs):
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()

        with tempfile.TemporaryDirectory() as template_directory:
            self._write_safe_template(template_directory)
            env = {
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
                "HUNTER350_NUCLEI_INTERACTSH_TOKEN": "",
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status",
                       return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._template_update",
                       return_value={"status": "CURRENT", "updated_at": 1}), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen) as runner:
                run_nuclei_batch(self.program, self.targets, max_targets=1)
                command = runner.call_args.args[0]
        self.assertIn("-no-interactsh", command)
        self.assertIn("-dast", command)
        self.assertNotIn("-fuzz-aggression", command)
        self.assertNotIn("-interactsh-server", command)


    def test_permission_guard_reports_operation_without_exposing_path(self):
        import hunter350.nuclei_runner as nuclei_runner

        def denied():
            raise PermissionError(13, "permission denied", "/data/private-path")

        with self.assertRaises(nuclei_runner.NucleiPermissionError) as raised:
            nuclei_runner._guard_nuclei_operation("target_inventory_write", denied)

        self.assertEqual(raised.exception.stage, "target_inventory_write")
        self.assertEqual(raised.exception.errno, 13)
        self.assertNotIn("/data/private-path", str(raised.exception))

    def test_supplied_template_fingerprint_avoids_second_inventory_walk(self):
        observed_markers = []

        def fake_popen(command, **kwargs):
            Path(command[command.index("-output") + 1]).write_text("", encoding="utf-8")
            observed_markers.extend(
                (Path(home) / "state").rglob("scope-safe-templates.ready")
            )
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()

        with tempfile.TemporaryDirectory() as template_directory, tempfile.TemporaryDirectory() as home:
            self._write_safe_template(template_directory)
            env = {
                "HOME": home,
                "HUNTER350_NUCLEI_STATE_DIR": str(Path(home) / "persistent-state"),
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_URL": "",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
            }
            supplied = {
                "status": "READY", "digest": "precomputed-template-digest",
                "template_update": {"status": "CURRENT"},
            }
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner.nuclei_template_fingerprint",
                       side_effect=AssertionError("duplicate template fingerprint")), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner._scope_snapshot_matches", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen):
                result = run_nuclei_batch(
                    self.program, self.targets, max_targets=1,
                    template_fingerprint=supplied,
                )
            self.assertTrue(Path(home, "persistent-state").is_dir())
            self.assertFalse(Path(home, ".hunter350", "nuclei-state").exists())

        self.assertEqual(result["status"], "COMPLETED")
        self.assertEqual(result["processed_endpoints"], 1)


    def test_template_resource_directory_is_walked_once_for_many_templates(self):
        original_rglob = Path.rglob
        calls = {}

        def counted_rglob(path, pattern):
            key = str(path)
            calls[key] = calls.get(key, 0) + 1
            return original_rglob(path, pattern)

        with tempfile.TemporaryDirectory() as source, tempfile.TemporaryDirectory() as destination:
            folder = Path(source, "templates")
            folder.mkdir()
            for index in range(4):
                Path(folder, f"template-{index}.yaml").write_text("id: test", encoding="utf-8")
            Path(folder, "payload.txt").write_text("safe", encoding="utf-8")
            with patch("hunter350.nuclei_runner._template_is_scope_safe", return_value=True), \
                 patch.object(Path, "rglob", counted_rglob):
                accepted = _prepare_scope_safe_templates(
                    Path(source), Path(destination), owned_oast=False, asset=self.asset,
                )

        self.assertEqual(accepted, 4)
        self.assertEqual(calls[str(Path(source))], 1)
        self.assertEqual(calls[str(folder)], 1)



    def test_nuclei_readiness_marker_is_outside_template_input_directory(self):
        marker_observations = []

        def fake_popen(command, **kwargs):
            template_input = Path(command[command.index("-templates") + 1])
            marker = template_input.parent / "scope-safe-templates.ready"
            marker_observations.append((marker.is_file(), marker.parent != template_input))
            Path(command[command.index("-output") + 1]).write_text("", encoding="utf-8")
            return type("Process", (), {
                "returncode": 0,
                "communicate": lambda self, timeout=None: ("", ""),
            })()

        with tempfile.TemporaryDirectory() as template_directory, tempfile.TemporaryDirectory() as home:
            self._write_safe_template(template_directory)
            env = {
                "HOME": home,
                "HUNTER350_NUCLEI_STATE_DIR": str(Path(home) / "state"),
                "HUNTER350_NUCLEI_TEMPLATE_DIR": template_directory,
                "HUNTER350_NUCLEI_LOCAL_ENABLED": "true",
                "HUNTER350_NUCLEI_INTERACTSH_OWNED": "false",
            }
            supplied = {"status": "READY", "digest": "test-template-digest",
                        "template_update": {"status": "CURRENT"}}
            with patch.dict(os.environ, env, clear=False), \
                 patch("hunter350.nuclei_runner.automation_policy_status", return_value="AUTOMATION_ALLOWED"), \
                 patch("hunter350.nuclei_runner._current_assets", return_value=[self.asset]), \
                 patch("hunter350.nuclei_runner.shutil.which", return_value="/usr/bin/nuclei"), \
                 patch("hunter350.nuclei_runner._validate_scope_safe_templates", return_value=True), \
                 patch("hunter350.nuclei_runner._scope_snapshot_matches", return_value=True), \
                 patch("hunter350.nuclei_runner.subprocess.Popen", side_effect=fake_popen):
                result = run_nuclei_batch(self.program, self.targets, max_targets=1,
                                          template_fingerprint=supplied)
        self.assertEqual(marker_observations, [(True, True)])
        self.assertEqual(result["status"], "COMPLETED")

    def test_template_update_throttles_in_process_even_when_marker_writes_fail(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as templates:
            os.chmod(home, 0o500)  # simulate ownership/permission drift on $HOME state

            def update(command, **_kwargs):
                destination = Path(command[command.index("-update-template-dir") + 1])
                destination.mkdir(parents=True, exist_ok=True)
                Path(destination, "safe.yaml").write_text("id: safe", encoding="utf-8")
                return SimpleNamespace(returncode=0)

            try:
                with patch.dict(os.environ, {
                    "HOME": home, "NUCLEI_TEMPLATES_DIR": templates,
                    "HUNTER350_NUCLEI_TEMPLATE_DIR": "",
                }), patch("hunter350.nuclei_runner.subprocess.run", side_effect=update) as run:
                    first = _template_update("/usr/bin/nuclei")
                    second = _template_update("/usr/bin/nuclei")
            finally:
                os.chmod(home, 0o700)
            self.assertEqual(first["status"], "UPDATED")
            self.assertFalse(first.get("marker_persisted", True))
            self.assertEqual(second["status"], "CURRENT",
                             "process-local throttle must hold even without a disk marker")
            run.assert_called_once()

    def test_template_update_failure_backoff_spares_the_next_cycle(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory() as home, tempfile.TemporaryDirectory() as templates:
            Path(templates, "existing.yaml").write_text("id: existing", encoding="utf-8")
            with patch.dict(os.environ, {
                "HOME": home, "NUCLEI_TEMPLATES_DIR": templates,
                "HUNTER350_NUCLEI_TEMPLATE_DIR": "",
            }), patch("hunter350.nuclei_runner.subprocess.run",
                      return_value=SimpleNamespace(returncode=1, stdout="", stderr="boom")) as run:
                first = _template_update("/usr/bin/nuclei")
                second = _template_update("/usr/bin/nuclei")
            self.assertEqual(first["status"], "UPDATE_FAILED")
            self.assertEqual(second["status"], "RETRY_BACKOFF")
            run.assert_called_once()


class TemplateValidationStorageTests(unittest.TestCase):
    def test_validation_uses_ephemeral_writable_home_and_never_persistent_home(self):
        with tempfile.TemporaryDirectory() as directory:
            template_dir = Path(directory, "staging", "scope-safe-templates")
            template_dir.mkdir(parents=True)
            (template_dir / "sample.yaml").write_text(
                "id: ephemeral-sample\n", encoding="utf-8"
            )
            binary = Path(directory, "nuclei")
            binary.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            binary.chmod(0o755)
            home = Path(directory, "unwritable-home-that-must-not-be-created")
            runner._TEMPLATE_VALIDATION_CACHE.clear()
            observed = {}

            def fake_validation(_command, **kwargs):
                env = kwargs["env"]
                observed.update({
                    "isolated_home": env["HOME"] != str(home),
                    "home_writable": os.access(env["HOME"], os.W_OK),
                    "config_writable": os.access(env["XDG_CONFIG_HOME"], os.W_OK),
                    "cache_writable": os.access(env["XDG_CACHE_HOME"], os.W_OK),
                    "cwd_is_home": kwargs["cwd"] == env["HOME"],
                })
                return type("Completed", (), {"returncode": 0})()

            with patch("hunter350.nuclei_runner.subprocess.run", side_effect=fake_validation) as run:
                self.assertTrue(runner._validate_scope_safe_templates(
                    str(binary), template_dir, "digest-a", str(home),
                ))
            run.assert_called_once()
            self.assertTrue(all(observed.values()))
            self.assertFalse(home.exists())

    def test_permission_error_during_validator_launch_is_a_validation_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            template_dir = Path(directory, "staging", "scope-safe-templates")
            template_dir.mkdir(parents=True)
            (template_dir / "sample.yaml").write_text(
                "id: permission-sample\n", encoding="utf-8"
            )
            binary = Path(directory, "nuclei")
            binary.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            binary.chmod(0o755)
            runner._TEMPLATE_VALIDATION_CACHE.clear()
            with patch("hunter350.nuclei_runner.subprocess.run",
                       side_effect=PermissionError(13, "permission denied")):
                self.assertFalse(runner._validate_scope_safe_templates(
                    str(binary), template_dir, "digest-b", directory,
                ))


    def test_validation_failure_reports_diagnostics_and_backs_off(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory, "staging")
            root.mkdir()
            template_dir = root / "scope-safe-templates"
            template_dir.mkdir()
            (template_dir / "sample.yaml").write_text(
                "id: backoff-sample\n", encoding="utf-8"
            )
            binary = Path(directory, "nuclei")
            binary.write_text("#!/bin/sh\\nexit 0\\n", encoding="utf-8")
            binary.chmod(0o755)
            runner._TEMPLATE_VALIDATION_CACHE.clear()
            stats = {}
            with patch("hunter350.nuclei_runner.subprocess.run",
                       return_value=type("Completed", (), {
                           "returncode": 1, "stdout": "",
                           "stderr": "yaml syntax error near line 3",
                       })()) as run:
                self.assertFalse(runner._validate_scope_safe_templates(
                    str(binary), template_dir, "digest-fail", directory,
                    diagnostics=stats,
                ))
            self.assertEqual(stats.get("validation_error"), "VALIDATE_EXIT_NONZERO")
            self.assertEqual(stats.get("validation_returncode"), 1)
            self.assertIn("yaml syntax error", str(stats.get("validation_diagnostic", "")))
            deferred = {}
            with patch("hunter350.nuclei_runner.subprocess.run") as run_again:
                self.assertFalse(runner._validate_scope_safe_templates(
                    str(binary), template_dir, "digest-fail", directory,
                    diagnostics=deferred,
                ))
            run_again.assert_not_called()
            self.assertTrue(deferred.get("validation_deferred"))
            self.assertEqual(deferred.get("validation_error"), "VALIDATE_EXIT_NONZERO")
            run.assert_called_once()


class DiagnosticSanitizationTests(unittest.TestCase):
    def test_authorization_bearer_and_basic_credentials_are_fully_redacted(self):
        from hunter350.nuclei_runner import _sanitize_template_update_diagnostic

        diagnostic = _sanitize_template_update_diagnostic(
            "Authorization: Bearer abc.def.ghi",
            "Proxy-Authorization: Basic dXNlcjpwYXNz",
            "Bearer standalone-token",
            "api_key=private-key",
        )
        for secret in ("abc.def.ghi", "dXNlcjpwYXNz", "standalone-token", "private-key"):
            self.assertNotIn(secret, diagnostic)
        self.assertIn("[REDACTED]", diagnostic)

    def test_failure_diagnostics_redact_urls_and_are_bounded(self):
        from hunter350.nuclei_runner import _sanitize_template_update_diagnostic

        diagnostic = _sanitize_template_update_diagnostic(
            "ERR request https://host.example/path?token=secret failed: connection refused"
        )
        self.assertNotIn("host.example", diagnostic)
        self.assertNotIn("secret", diagnostic)
        self.assertIn("[URL_REDACTED]", diagnostic)
        self.assertLessEqual(len(diagnostic), 600)


if __name__ == "__main__":
    unittest.main()
