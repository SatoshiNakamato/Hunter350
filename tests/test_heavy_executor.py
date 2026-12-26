"""Tests for encrypted GitHub heavy-job handoff."""
import io
import json
import os
import tempfile
import zipfile
from unittest import TestCase, main, mock

from cryptography.fernet import Fernet

from hunter350 import heavy_executor as heavy
from hunter350.research_memory import ResearchMemory


class HeavyExecutorTests(TestCase):
    def test_remote_executor_refuses_when_hackerone_is_paused(self):
        with (
            mock.patch.dict(os.environ, {
                "HUNTER350_HACKERONE_ENABLED": "false",
                "HUNTER350_NUCLEI_ENABLED": "true",
            }),
            mock.patch.object(heavy.Path, "read_text", side_effect=AssertionError("request must not be read")),
        ):
            with self.assertRaisesRegex(heavy.HeavyExecutorError, "HackerOne integration is disabled"):
                heavy.execute_nuclei_request("untrusted-request.json")

    def test_remote_executor_refuses_when_nuclei_is_disabled(self):
        with (
            mock.patch.dict(os.environ, {
                "HUNTER350_HACKERONE_ENABLED": "true",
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

    def test_dispatch_failure_is_fail_closed(self):
        with mock.patch.object(heavy,"_api",side_effect=heavy.HeavyExecutorError("offline")):
            with self.assertRaises(heavy.HeavyExecutorError):
                heavy.dispatch_nuclei_job("wickr",[{"url":"https://www.wickr.com","scope_reference":"asset"}],start_offset=0,target_digest="a",scan_digest="b")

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
        rid=__import__("hashlib").sha256(b"wickr|digest|0|0").hexdigest()[:32]
        existing={"display_title":f"Heavy Nuclei {rid}","status":"in_progress"}
        with mock.patch.object(heavy,"_api",return_value={"workflow_runs":[existing]}) as api:
            result=heavy.dispatch_nuclei_job("wickr",[{"url":"https://www.wickr.com","scope_reference":"asset"}],
                start_offset=0,target_digest="target",scan_digest="digest")
        self.assertEqual(result,rid)
        self.assertEqual(api.call_count,1)

    def test_invalid_ciphertext_rejected(self):
        rid = "b" * 32
        buf = io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z: z.writestr("result.enc",b"bad-ciphertext")
        run={"id":1,"display_title":f"Heavy Nuclei {rid}","status":"completed","conclusion":"success"}
        with mock.patch.object(heavy,"_api",side_effect=[{"workflow_runs":[run]},{"artifacts":[{"id":2,"name":heavy.PREFIX+rid,"expired":False}]},buf.getvalue()]):
            with self.assertRaises(heavy.HeavyExecutorError): heavy.poll_nuclei_job(rid)

    def test_duplicate_identifier_rejected(self):
        with self.assertRaises(heavy.HeavyExecutorError): heavy.poll_nuclei_job("../bad")

    def test_oversized_inventory_rejected(self):
        rows=[{"url":"https://example.com","scope_reference":"x"}]*201
        with self.assertRaises(heavy.HeavyExecutorError):
            heavy.dispatch_nuclei_job("wickr",rows,start_offset=0,target_digest="a",scan_digest="b")

if __name__ == "__main__":
    main()
