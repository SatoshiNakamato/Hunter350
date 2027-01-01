"""Restart/duplicate/concurrency validation for chain persistence + probe helpers."""
import hashlib
import tempfile
import threading
import unittest
from pathlib import Path

from hunter350.research_memory import ResearchMemory


def _finding(fid, severity="low", target="https://app.example.test/x"):
    return {
        "id": fid, "program": "hcaptcha", "target": target,
        "root_cause": "some-class", "severity": severity,
        "scope_confirmed": True, "policy_allows_test": True, "reproducible": True,
        "actual_security_failure": True, "demonstrated_impact": True,
        "researcher_controlled_data": True,
        "evidence_artifact": "evidence", "impact_statement": "impact",
        "reproduction_steps": "steps",
    }


def _edge(frm="https://app.example.test/a", to="https://app.example.test/b"):
    return {
        "from_endpoint": frm, "from_class": "ssrf",
        "to_endpoint": to, "to_class": "open_redirect",
        "dependency": "server fetches attacker URL then redirects",
        "combined_impact": "internal fetch followed by victim redirect",
        "evidence_sha256": hashlib.sha256(b"edge-evidence").hexdigest(),
        "proof_status": "EVIDENCE_CAPTURED", "proof_origin": "RESEARCHER_OWNED_CALLBACK",
    }


class RestartRecoveryTests(unittest.TestCase):
    def test_findings_edges_and_deliveries_survive_restart(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path=path)
            memory.record_validated_chain_findings("hcaptcha", [_finding("f-1", "high")])
            memory.record_chain_edges("hcaptcha", [_edge()])
            memory.record_delivered_chain_signatures("hcaptcha", ["sig-1"])
            restarted = ResearchMemory(path=path)
            self.assertEqual([r["id"] for r in restarted.validated_chain_findings("hcaptcha")], ["f-1"])
            self.assertEqual(len(restarted.chain_edges_for("hcaptcha")), 1)
            self.assertEqual(restarted.delivered_chain_signatures("hcaptcha"), {"sig-1"})

    def test_duplicate_observations_update_in_place(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(path=str(Path(directory) / "research.json"))
            for _ in range(3):
                memory.record_validated_chain_findings("hcaptcha", [_finding("dup", "medium")])
            memory.record_chain_edges("hcaptcha", [_edge(), _edge()])
            rows = memory.validated_chain_findings("hcaptcha")
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["seen_count"], 3)
            self.assertEqual(len(memory.chain_edges_for("hcaptcha")), 1)


class CompactionSeverityLadderTests(unittest.TestCase):
    def test_informational_evicted_first_critical_last(self):
        with tempfile.TemporaryDirectory() as directory:
            memory = ResearchMemory(path=str(Path(directory) / "research.json"))
            ladder = [_finding(f"sev-{s}", s) for s in ("critical", "high", "medium", "low", "informational")]
            memory.record_validated_chain_findings("hcaptcha", ladder)
            bulk = [_finding(f"bulk-{i}", "informational", target=f"https://app.example.test/y{i}")
                    for i in range(520)]
            memory.record_validated_chain_findings("hcaptcha", bulk)
            memory.save()
            ids = {row["id"] for row in memory.validated_chain_findings("hcaptcha")}
            self.assertIn("sev-critical", ids)
            self.assertIn("sev-high", ids)
            self.assertNotIn("sev-informational", ids)
            self.assertLessEqual(len(ids), 500)


class SimultaneousUpdateTests(unittest.TestCase):
    def test_concurrent_recording_loses_nothing(self):
        with tempfile.TemporaryDirectory() as directory:
            path = str(Path(directory) / "research.json")
            memory = ResearchMemory(path=path)
            errors = []

            def worker(worker_id):
                try:
                    for i in range(20):
                        memory.record_validated_chain_findings(
                            "hcaptcha", [_finding(f"w{worker_id}-{i}")])
                except Exception as exc:  # noqa: BLE001
                    errors.append(type(exc).__name__)

            threads = [threading.Thread(target=worker, args=(n,)) for n in range(6)]
            for t in threads:
                t.start()
            for t in threads:
                t.join()
            self.assertEqual(errors, [])
            restarted = ResearchMemory(path=path)
            self.assertEqual(len(restarted.validated_chain_findings("hcaptcha")), 120)


class SensitivePathSignalTests(unittest.TestCase):
    def test_git_and_env_markers(self):
        from hunter350.autonomous_validation import (
            _sensitive_path_signal,
            _sensitive_path_urls,
        )

        self.assertTrue(_sensitive_path_signal(
            "/.git/config", 200, "text/plain",
            "[core]\n\trepositoryformatversion = 0\n")[0])
        self.assertTrue(_sensitive_path_signal(
            "/.git/HEAD", 200, "text/plain", "ref: refs/heads/main\n")[0])
        self.assertTrue(_sensitive_path_signal(
            "/.env", 200, "text/plain", "API_SECRET_KEY=abc123\n")[0])
        self.assertFalse(_sensitive_path_signal(
            "/.env", 200, "text/html", "<html>not found</html>")[0])
        self.assertFalse(_sensitive_path_signal(
            "/.git/config", 404, "text/html", "[core] repositoryformatversion")[0])
        urls = _sensitive_path_urls("https://dashboard.example.test/login?next=/x")
        self.assertEqual(urls[0], "https://dashboard.example.test/.git/config")


if __name__ == "__main__":
    unittest.main()
