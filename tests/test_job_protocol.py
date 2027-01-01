"""Typed job protocol contract tests (#264/#267): fail-closed validation."""
import json
import unittest

from hunter350.job_protocol import (
    ADAPTERS,
    IMPLEMENTED_ADAPTERS,
    JobManifest,
    JobProtocolError,
    adapter_policy,
    deterministic_job_id,
)


def _manifest(**overrides) -> JobManifest:
    kwargs = dict(
        job_id="a" * 64,
        idempotency_key="b" * 64,
        adapter="nuclei.scan",
        adapter_version="1",
        program_handle="wickr",
        policy_digest="c" * 64,
        scope_digest="d" * 64,
        targets=({"url": "https://example.com/path?q=ok", "scope_reference": "doc-1"},),
        input_digest="e" * 64,
    )
    kwargs.update(overrides)
    return JobManifest(**kwargs)


class JobProtocolTests(unittest.TestCase):
    def test_valid_manifest_round_trips(self):
        manifest = _manifest()
        restored = JobManifest.from_bytes(manifest.to_bytes())
        self.assertEqual(restored, manifest)

    def test_only_implemented_adapters_validate(self):
        for adapter in ADAPTERS:
            with self.subTest(adapter=adapter):
                manifest = _manifest(adapter=adapter)
                if adapter in IMPLEMENTED_ADAPTERS:
                    self.assertEqual(manifest.validate(), manifest)
                else:
                    with self.assertRaisesRegex(JobProtocolError, "declared but not implemented"):
                        manifest.validate()

    def test_unknown_adapter_rejected(self):
        with self.assertRaisesRegex(JobProtocolError, "allow-listed"):
            _manifest(adapter="shell.run").validate()
        with self.assertRaisesRegex(JobProtocolError, "allow-listed"):
            adapter_policy("shell.run")

    def test_adapter_policy_returns_defensive_copy(self):
        policy = adapter_policy("nuclei.scan")
        policy["activity"] = "tampered"
        self.assertEqual(adapter_policy("nuclei.scan")["activity"], "active_validation")

    def test_schema_version_and_field_bounds(self):
        cases = [
            ({"schema_version": 2}, "schema"),
            ({"job_id": "xyz"}, "job_id"),
            ({"job_id": "a" * 65}, "job_id"),
            ({"idempotency_key": ""}, "idempotency_key"),
            ({"adapter_version": ""}, "adapter_version"),
            ({"program_handle": "bad handle!"}, "program_handle"),
            ({"policy_digest": "c" * 63}, "policy_digest"),
            ({"scope_digest": "zz" * 32}, "scope_digest"),
            ({"input_digest": "E" * 64}, "input_digest"),
            ({"attempt": True}, "attempt"),
            ({"attempt": -1}, "attempt"),
            ({"attempt": 101}, "attempt"),
            ({"timeout_seconds": 4}, "timeout"),
            ({"timeout_seconds": 5401}, "timeout"),
            ({"timeout_seconds": "600"}, "timeout"),
            ({"output_limit_bytes": 512}, "output limit"),
            ({"output_limit_bytes": 8_000_001}, "output limit"),
        ]
        for overrides, needle in cases:
            with self.subTest(overrides=overrides):
                with self.assertRaisesRegex(JobProtocolError, needle):
                    _manifest(**overrides).validate()

    def test_unsafe_targets_rejected(self):
        bad_urls = [
            "https://user:pass@example.com/",
            "https://example.com/#fragment",
            "ftp://example.com/",
            "https://example.com:0/",
            "https://example.com/?token=abc",
            "https://example.com/?Password=hunter2",
            "https://example.com/?api_key=abc",
            "https://example.com/?session=abc",
            "https://exa mple.com/",
            "example.com/no-scheme",
            "https://example.com/" + "a" * 2100,
        ]
        for url in bad_urls:
            with self.subTest(url=url[:48]):
                manifest = _manifest(targets=({"url": url, "scope_reference": "doc-1"},))
                with self.assertRaises(JobProtocolError):
                    manifest.validate()

    def test_target_record_schema_is_exact(self):
        bad_rows = [
            {"url": "https://example.com/"},
            {"url": "https://example.com/", "scope_reference": "doc-1", "shell": "id"},
            {"url": "https://example.com/", "scope_reference": ""},
            {"url": 42, "scope_reference": "doc-1"},
            "https://example.com/",
        ]
        for row in bad_rows:
            with self.subTest(row=str(row)[:48]):
                with self.assertRaises(JobProtocolError):
                    _manifest(targets=(row,)).validate()

    def test_target_count_and_types_bounded(self):
        row = {"url": "https://example.com/", "scope_reference": "doc-1"}
        with self.assertRaisesRegex(JobProtocolError, "target inventory"):
            _manifest(targets=tuple([row] * 201)).validate()
        with self.assertRaisesRegex(JobProtocolError, "target inventory"):
            _manifest(targets=[row]).validate()

    def test_empty_target_inventory_rejected(self):
        # An empty inventory can never produce findings: the only
        # implemented adapter (nuclei.scan) iterates explicit targets,
        # so accepting it would enqueue a no-op dispatch. Rejected at
        # validation, on both the direct and from_bytes paths.
        with self.assertRaisesRegex(JobProtocolError,
                                     "target inventory must not be empty"):
            _manifest(targets=()).validate()
        payload = json.loads(_manifest().to_bytes())
        payload["targets"] = []
        with self.assertRaisesRegex(JobProtocolError,
                                     "target inventory must not be empty"):
            JobManifest.from_bytes(json.dumps(payload).encode())

    def test_oversized_manifest_rejected(self):
        row = {"url": "https://example.com/" + "a" * 2000, "scope_reference": "doc-1"}
        with self.assertRaisesRegex(JobProtocolError, "byte limit"):
            _manifest(targets=tuple([row] * 100)).validate()

    def test_from_bytes_rejects_malformed_payloads(self):
        valid = json.loads(_manifest().to_bytes())
        extra = dict(valid, unexpected="field")
        missing = {k: v for k, v in valid.items() if k != "attempt"}
        payloads = [
            b"not-json",
            b"[1,2,3]",
            json.dumps(extra).encode(),
            json.dumps(missing).encode(),
            json.dumps({**valid, "targets": {"url": "https://example.com/"}}).encode(),
            b"x" * 49_000,
        ]
        for raw in payloads:
            with self.subTest(raw=raw[:32]):
                with self.assertRaises(JobProtocolError):
                    JobManifest.from_bytes(raw)

    def test_deterministic_job_id_stable_and_scoped(self):
        fields = dict(program_handle="wickr", adapter="nuclei.scan",
                      scope_digest="d" * 64, policy_digest="c" * 64,
                      input_digest="e" * 64, cursor="nuclei:0")
        first = deterministic_job_id(**fields)
        self.assertEqual(first, deterministic_job_id(**fields))
        self.assertEqual(len(first), 64)
        self.assertNotEqual(first, deterministic_job_id(**{**fields, "cursor": "nuclei:25"}))
        self.assertNotEqual(first, deterministic_job_id(**{**fields, "input_digest": "f" * 64}))

    def test_deterministic_job_id_rejects_unimplemented_adapter(self):
        with self.assertRaises(JobProtocolError):
            deterministic_job_id(program_handle="wickr", adapter="browser.recon_scoped",
                                 scope_digest="d" * 64, policy_digest="c" * 64,
                                 input_digest="e" * 64, cursor="x")
        with self.assertRaises(JobProtocolError):
            deterministic_job_id(program_handle="bad handle", adapter="nuclei.scan",
                                 scope_digest="d" * 64, policy_digest="c" * 64,
                                 input_digest="e" * 64, cursor="x")
        with self.assertRaises(JobProtocolError):
            deterministic_job_id(program_handle="wickr", adapter="nuclei.scan",
                                 scope_digest="", policy_digest="c" * 64,
                                 input_digest="e" * 64, cursor="x")


if __name__ == "__main__":
    unittest.main()
