"""Salvage behavior of nuclei scope-safe-template validation (2026-12-19 fix)."""
import tempfile
import unittest
from pathlib import Path

from hunter350 import nuclei_runner as runner

FAKE_NUCLEI = """#!/usr/bin/env python3
import pathlib
import sys
log = pathlib.Path(__file__).with_name("argv.log")
home_templates = pathlib.Path.home() / "nuclei-templates"
log.write_text(
    " ".join(sys.argv[1:])
    + "\\nhome_templates_dir=%s" % home_templates.is_dir(),
    encoding="utf-8",
)
args = sys.argv[1:]
targets = []
for i, token in enumerate(args):
    if token in ("-t", "-templates"):
        targets.append(args[i + 1])
if not targets:
    print("missing target")
    raise SystemExit(2)
candidates = []
for target in targets:
    path = pathlib.Path(target)
    if path.is_dir():
        candidates.extend(sorted(path.rglob("*.yaml")))
    elif path.suffix.lower() in {".yaml", ".yml"}:
        candidates.append(path)
bad = []
for path in candidates:
    if "BROKEN" in path.read_text(encoding="utf-8", errors="replace"):
        bad.append(path)
if bad:
    for path in bad:
        print("[ERR] Could not parse template %s: yaml unmarshal error" % path)
    raise SystemExit(1)
print("all templates validated")
raise SystemExit(0)
"""

ALWAYS_FAIL = """#!/usr/bin/env python3
print("could not start nuclei: some structural failure")
raise SystemExit(1)
"""


class ValidateSalvageTests(unittest.TestCase):
    def setUp(self) -> None:
        runner._TEMPLATE_VALIDATION_CACHE.clear()

    def _fake_binary(self, root: Path, script: str) -> str:
        binary = root / "fake-nuclei"
        binary.write_text(script, encoding="utf-8")
        binary.chmod(0o755)
        return str(binary)

    def test_unparseable_template_is_excluded_and_remainder_validates(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            templates = root / "state-key" / "scope-safe-templates"
            templates.mkdir(parents=True)
            (templates / "good-one.yaml").write_text("id: good-one\n", encoding="utf-8")
            (templates / "good-two.yaml").write_text("id: good-two\n", encoding="utf-8")
            (templates / "broken.yaml").write_text("id: broken\nBROKEN\n", encoding="utf-8")
            binary = self._fake_binary(root, FAKE_NUCLEI)
            stats: dict = {}
            self.assertTrue(runner._validate_scope_safe_templates(
                binary, templates, "digest-1", tmp, diagnostics=stats,
            ))
            self.assertFalse((templates / "broken.yaml").exists())
            self.assertTrue((templates / "good-one.yaml").exists())
            self.assertTrue((templates / "good-two.yaml").exists())
            self.assertEqual(stats.get("validation_templates_excluded"), 1)
            self.assertIn("broken.yaml", str(stats.get("validation_exclusion_sample", "")))
            argv = (root / "argv.log").read_text(encoding="utf-8")
            self.assertIn("-validate", argv)
            self.assertIn("-no-color", argv)
            self.assertIn("-duc", argv)
            self.assertNotIn("-silent", argv)
            self.assertIn("home_templates_dir=True", argv)

    def test_structural_failure_stays_fail_closed_with_diagnostic(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            templates = root / "state-key" / "scope-safe-templates"
            templates.mkdir(parents=True)
            (templates / "good.yaml").write_text("id: good\n", encoding="utf-8")
            binary = self._fake_binary(root, ALWAYS_FAIL)
            stats: dict = {}
            self.assertFalse(runner._validate_scope_safe_templates(
                binary, templates, "digest-2", tmp, diagnostics=stats,
            ))
            self.assertTrue((templates / "good.yaml").exists())
            self.assertEqual(stats.get("validation_error"), "VALIDATE_EXIT_NONZERO")
            self.assertIn("structural", str(stats.get("validation_diagnostic", "")))

    def test_widespread_breakage_fails_closed_without_pruning(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            templates = root / "state-key" / "scope-safe-templates"
            templates.mkdir(parents=True)
            for name in ("broken-one.yaml", "broken-two.yaml"):
                (templates / name).write_text("BROKEN\n", encoding="utf-8")
            binary = self._fake_binary(root, FAKE_NUCLEI)
            stats: dict = {}
            self.assertFalse(runner._validate_scope_safe_templates(
                binary, templates, "digest-3", tmp, diagnostics=stats,
            ))
            self.assertTrue((templates / "broken-one.yaml").exists())
            self.assertTrue((templates / "broken-two.yaml").exists())
            self.assertEqual(stats.get("validation_error"), "VALIDATE_EXIT_NONZERO")


class DiagnosticSanitizerTests(unittest.TestCase):
    def test_bytes_output_is_decoded_and_error_lines_survive_trimming(self) -> None:
        from hunter350.nuclei_runner import _sanitize_template_update_diagnostic

        blob = (
            b"\n __ _\n ____ banner line ____\n\t\tprojectdiscovery.io\n"
            b"[WRN] The given path (/data/x/scope-safe-templates) is outside the "
            b"default template directory path (y)!\n"
            b"[ERR] Could not parse template /data/x/broken.yaml: yaml unmarshal error\n"
        )
        diagnostic = _sanitize_template_update_diagnostic(blob, "")
        self.assertNotIn("b'", diagnostic)
        self.assertIn("Could not parse template", diagnostic)
        self.assertIn("[WRN]", diagnostic)
        self.assertNotIn("banner line", diagnostic)

    def test_no_error_lines_keeps_the_tail(self) -> None:
        from hunter350.nuclei_runner import _sanitize_template_update_diagnostic

        noise = "\n".join(f"noise line {index}" for index in range(8))
        diagnostic = _sanitize_template_update_diagnostic(
            noise + "\nfinal actionable tail", ""
        )
        self.assertIn("final actionable tail", diagnostic)
        self.assertNotIn("noise line 0", diagnostic)


if __name__ == "__main__":
    unittest.main()
