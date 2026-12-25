"""Tests for encrypted GitHub heavy-job handoff."""
import io, json, os, unittest, zipfile
from unittest.mock import patch
from cryptography.fernet import Fernet
from hunter350 import heavy_executor as heavy

class HeavyExecutorTests(unittest.TestCase):
    def setUp(self):
        self.key=Fernet.generate_key()
        self.env=patch.dict(os.environ,{"HUNTER350_GITHUB_TOKEN":"test-token","HUNTER350_HEAVY_RESULT_KEY":self.key.decode()})
        self.env.start()
        self.addCleanup(self.env.stop)

    def test_dispatch_failure_is_fail_closed(self):
        with patch.object(heavy,"_api",side_effect=heavy.HeavyExecutorError("offline")):
            with self.assertRaises(heavy.HeavyExecutorError):
                heavy.dispatch_nuclei_job("wickr",[{"url":"https://www.wickr.com","scope_reference":"asset"}],start_offset=0,target_digest="a",scan_digest="b")

    def test_result_decrypts_and_matches_request(self):
        rid="a"*32
        payload={"schema":1,"request_id":rid,"outcome":{"status":"OK"}}
        buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z: z.writestr("result.enc",Fernet(self.key).encrypt(json.dumps(payload).encode()))
        run={"id":1,"display_title":f"Heavy Nuclei {rid}","status":"completed","conclusion":"success"}
        with patch.object(heavy,"_api",side_effect=[{"workflow_runs":[run]},{"artifacts":[{"id":2,"name":heavy.PREFIX+rid,"expired":False}]},buf.getvalue()]):
            result=heavy.poll_nuclei_job(rid)
        self.assertEqual(result["status"],"COMPLETED")

    def test_invalid_ciphertext_rejected(self):
        rid="b"*32; buf=io.BytesIO()
        with zipfile.ZipFile(buf,"w") as z: z.writestr("result.enc",b"bad-ciphertext")
        run={"id":1,"display_title":f"Heavy Nuclei {rid}","status":"completed","conclusion":"success"}
        with patch.object(heavy,"_api",side_effect=[{"workflow_runs":[run]},{"artifacts":[{"id":2,"name":heavy.PREFIX+rid,"expired":False}]},buf.getvalue()]):
            with self.assertRaises(heavy.HeavyExecutorError): heavy.poll_nuclei_job(rid)

    def test_duplicate_identifier_rejected(self):
        with self.assertRaises(heavy.HeavyExecutorError): heavy.poll_nuclei_job("../bad")

    def test_oversized_inventory_rejected(self):
        rows=[{"url":"https://example.com","scope_reference":"x"}]*201
        with self.assertRaises(heavy.HeavyExecutorError):
            heavy.dispatch_nuclei_job("wickr",rows,start_offset=0,target_digest="a",scan_digest="b")

if __name__=="__main__": unittest.main()
