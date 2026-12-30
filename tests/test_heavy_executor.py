"""Tests for encrypted GitHub heavy-job handoff."""
import io
import json
import os
import tempfile
import time
import zipfile
from unittest import TestCase, main, mock

from cryptography.fernet import Fernet

from hunter350 import heavy_executor as heavy
from hunter350.research_memory import ResearchMemory


class HeavyExecutorTests(TestCase):
    def test_remote_executor_keeps_nuclei_disabled_without_explicit_opt_in(self):
        with (
            mock.patch.dict(os.environ, {}, clear=True),
            mock.patch.object(heavy.Path, "read_text", side_effect=AssertionError("request must not be read")),
        ):
            with self.assertRaisesRegex(heavy.HeavyExecutorError, "Nuclei is disabled"):
                heavy.execute_nuclei_request("untrusted-request.json")

    def test_remote_executor_refuses_when_nuclei_is_disabled(self):
        with (
            mock.patch.dict(os.environ, {
                "HUNTER350_NUCLEI_ENABLED": "false",
            }),
            mock.patch.object(heavy.Path, "read_text", side_effect=AssertionError("request must not be read")),
        ):
            with self.assertRaisesRegex(heavy.HeavyExecutorError, "Nuclei is disabled"):
                heavy.execute_nuclei_request("untrusted-request.json")

    def test_executor_result_key_does_not_require_dispatch_token(self):
        key = Fernet.generate_key()
        with mock.patch.dict(os.environ, {"HUNTER350_HEAVY_RESULT_KEY": key.decode()}, clear=True):
            self.assertEqual(heavy._result_key(), key)

    def setUp(self):
        self.key = Fernet.generate_key()
        self.env = mock.patch.dict(os.environ,{"HUNTER350_GITHUB_TOKEN":"test-token","HUNTER350_HEAVY_RESULT_KEY":self.key.decode()})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_dispatch_payload_is_encrypted_before_entering_workflow_inputs(self):
        target = "https://example.com/private/path"
        captured = {}
        def fake_api(method, path, token, payload=None, binary=False):
            if method == "GET":
                return {"workflow_runs": []}
            captured.update(payload)
            return {}
        with mock.patch.object(heavy, "_api", side_effect=fake_api):
            request_id = heavy.dispatch_nuclei_job(
                "hcaptcha",
                [{"url": target, "scope_reference": "scope-1"}],
                start_offset=0, target_digest="a" * 64, scan_digest="b" * 64,
            )
        encoded = captured["inputs"]["request_b64"]
        self.assertNotIn(target, encoded)
        encrypted = __import__("base64").urlsafe_b64decode(encoded.encode())
        request = json.loads(Fernet(self.key).decrypt(encrypted))
        self.assertEqual(request["request_id"], request_id)
        self.assertEqual(request["targets"][0]["url"], target)

    def test_dispatch_failure_is_fail_closed(self):
        with mock.patch.object(heavy,"_api",side_effect=heavy.HeavyExecutorError("offline")):
            with self.assertRaises(heavy.HeavyExecutorError):
                heavy.dispatch_nuclei_job("wickr",[{"url":"https://www.wickr.com","scope_reference":"asset"}],start_offset=0,target_digest="a"*64,scan_digest="b"*64)

    def test_result_decrypts_and_matches_request(self):
        rid = "a" * 32
        payload={"schema":1,"request_id":rid,"outcome":{"status":"OK"}}
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z: z.writestr("result.enc",Fernet(self.key).encrypt(json.dumps(payload).encode()))
        run={"id":1,"display_title":f"Heavy Nuclei {rid}","status":"completed","conclusion":"success"}
        with mock.patch.object(heavy,"_api",side_effect=[{"workflow_runs":[run]},{"artifacts":[{"id":2,"name":heavy.PREFIX+rid,"expired":False}]},buf.getvalue()]):
            result=heavy.poll_nuclei_job(rid)
        self.assertEqual(result["status"],"COMPLETED")

    def test_interrupted_job_remains_pending(self):
        rid = "c" * 32
        run={"id":3,"display_title":f"Heavy Nuclei {rid}","status":"in_progress","conclusion":None}
        with mock.patch.object(heavy,"_api",return_value={"workflow_runs":[run]}):
            result=heavy.poll_nuclei_job(rid)
        self.assertEqual(result["status"],"RUNNING")

    def test_cursor_survives_worker_restart(self):
        with tempfile.TemporaryDirectory() as folder:
            path=os.path.join(folder,"research.json")
            memory=ResearchMemory(path)
            memory.set_work_cursor("wickr","nuclei_validation","d"*64,0,4,
                cycle_complete=False,cursor_state={"remote_job_id":"e"*32,"remote_status":"DISPATCHED"})
            recovered=ResearchMemory(path)
            cursor=recovered.work_cursor_for("wickr","nuclei_validation","d"*64)
            self.assertEqual(cursor["cursor_state"]["remote_job_id"],"e"*32)
            self.assertFalse(cursor["cycle_complete"])

    def test_duplicate_dispatch_reuses_existing_run(self):
        digest = "b" * 64
        rid=__import__("hashlib").sha256(f"wickr|{digest}|0|0".encode()).hexdigest()[:32]
        existing={"display_title":f"Heavy Nuclei {rid}","status":"in_progress"}
        with mock.patch.object(heavy,"_api",return_value={"workflow_runs":[existing]}) as api:
            result=heavy.dispatch_nuclei_job("wickr",[{"url":"https://www.wickr.com","scope_reference":"asset"}],
                start_offset=0,target_digest="a"*64,scan_digest=digest)
        self.assertEqual(result,rid)
        self.assertEqual(api.call_count,1)

    def test_invalid_ciphertext_rejected(self):
        rid = "b" * 32
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z: z.writestr("result.enc",b"bad-ciphertext")
        run={"id":1,"display_title":f"Heavy Nuclei {rid}","status":"completed","conclusion":"success"}
        with mock.patch.object(heavy,"_api",side_effect=[{"workflow_runs":[run]},{"artifacts":[{"id":2,"name":heavy.PREFIX+rid,"expired":False}]},buf.getvalue()]):
            with self.assertRaises(heavy.HeavyExecutorError): heavy.poll_nuclei_job(rid)

    def test_dispatch_rejects_sensitive_url_query_values(self):
        with self.assertRaisesRegex(heavy.HeavyExecutorError, "sensitive URL data"):
            heavy.dispatch_nuclei_job(
                "hcaptcha",
                [{"url": "https://example.com/reset?token=secret-value", "scope_reference": "scope"}],
                start_offset=0, target_digest="a" * 64, scan_digest="b" * 64,
            )

    def test_dispatch_rejects_invalid_digest_and_offset(self):
        with self.assertRaisesRegex(heavy.HeavyExecutorError, "target inventory digest"):
            heavy.dispatch_nuclei_job(
                "hcaptcha", [], start_offset=0, target_digest="bad", scan_digest="b" * 64,
            )
        with self.assertRaisesRegex(heavy.HeavyExecutorError, "start offset"):
            heavy.dispatch_nuclei_job(
                "hcaptcha", [], start_offset=-1, target_digest="a" * 64, scan_digest="b" * 64,
            )

    def test_remote_executor_rejects_request_id_not_bound_to_payload(self):
        request = {
            "schema": 1, "request_id": "f" * 32, "handle": "hcaptcha",
            "targets": [], "start_offset": 0, "target_digest": "a" * 64,
            "scan_digest": "b" * 64, "max_targets": 5, "attempt": 0,
            "created_at": int(time.time()),
        }
        with tempfile.NamedTemporaryFile("w", encoding="utf-8") as handle:
            handle.write(Fernet(self.key).encrypt(json.dumps(request).encode()).decode())
            handle.flush()
            with mock.patch.dict(os.environ, {
                "HUNTER350_NUCLEI_ENABLED": "true",
                "HUNTER350_HEAVY_RESULT_KEY": self.key.decode(),
            }):
                with self.assertRaisesRegex(heavy.HeavyExecutorError, "identity does not match"):
                    heavy.execute_nuclei_request(handle.name)

    def test_remote_executor_decrypts_valid_request_and_encrypts_result(self):
        from hashlib import sha256
        from pathlib import Path
        handle = "hcaptcha"
        scan_digest = "c" * 64
        request_id = sha256(f"{handle}|{scan_digest}|0|0".encode()).hexdigest()[:32]
        request = {
            "schema": 1, "request_id": request_id, "handle": handle,
            "targets": [{"url": "https://hcaptcha.com/", "scope_reference": "scope-1"}],
            "start_offset": 0, "target_digest": "a" * 64,
            "scan_digest": scan_digest, "max_targets": 5, "attempt": 0,
            "created_at": int(time.time()),
        }
        with tempfile.NamedTemporaryFile("wb") as handle_file:
            handle_file.write(Fernet(self.key).encrypt(json.dumps(request).encode()))
            handle_file.flush()
            captured = {}
            def write_result(_path, data):
                captured["encrypted"] = data
                return len(data)
            with (
                mock.patch.dict(os.environ, {
                    "HUNTER350_NUCLEI_ENABLED": "true",
                    "HUNTER350_HEAVY_RESULT_KEY": self.key.decode(),
                }),
                mock.patch("hunter350.program_library.fetch_program_details", return_value={
                    "handle": "hcaptcha", "research_eligible": True, "policy": "Automated scanning allowed.",
                }),
                mock.patch("hunter350.policy.activity_policy_allows", return_value=True),
                mock.patch("hunter350.nuclei_runner.nuclei_template_fingerprint", return_value={"digest": "d" * 64}),
                mock.patch("hunter350.nuclei_runner.run_nuclei_batch", return_value={
                    "status": "COMPLETED", "coverage_complete": True,
                }),
                mock.patch.object(Path, "write_bytes", write_result),
            ):
                self.assertEqual(heavy.execute_nuclei_request(handle_file.name), 0)
        result = json.loads(Fernet(self.key).decrypt(captured["encrypted"]))
        self.assertEqual(result["request_id"], request_id)
        self.assertEqual(result["outcome"]["status"], "COMPLETED")

    def test_api_artifact_download_is_size_bounded(self):
        class Response:
            def __enter__(self): return self
            def __exit__(self, *args): return False
            def read(self, limit): return b"x" * limit
        with mock.patch("urllib.request.urlopen", return_value=Response()):
            with self.assertRaisesRegex(heavy.HeavyExecutorError, "safe size limit"):
                heavy._api("GET", "/repos/example", "token", binary=True)

    def test_poll_rejects_extra_zip_entries(self):
        rid = "d" * 32
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w") as z:
            z.writestr("result.enc", Fernet(self.key).encrypt(
                json.dumps({"schema": 1, "request_id": rid}).encode()
            ))
            z.writestr("unexpected.txt", b"extra")
        run = {"id": 1, "display_title": f"Heavy Nuclei {rid}", "status": "completed", "conclusion": "success"}
        with mock.patch.object(heavy, "_api", side_effect=[
            {"workflow_runs": [run]},
            {"artifacts": [{"id": 2, "name": heavy.PREFIX + rid, "expired": False}]},
            buf.getvalue(),
        ]):
            with self.assertRaisesRegex(heavy.HeavyExecutorError, "malformed"):
                heavy.poll_nuclei_job(rid)

    def test_duplicate_identifier_rejected(self):
        with self.assertRaises(heavy.HeavyExecutorError): heavy.poll_nuclei_job("../bad")

    def test_oversized_inventory_rejected(self):
        rows=[{"url":"https://example.com","scope_reference":"x"}]*201
        with self.assertRaises(heavy.HeavyExecutorError):
            heavy.dispatch_nuclei_job("wickr",rows,start_offset=0,target_digest="a"*64,scan_digest="b"*64)

if __name__ == "__main__":
    main()
