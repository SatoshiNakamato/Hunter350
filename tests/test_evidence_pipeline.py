import json, tempfile, unittest
from pathlib import Path
from unittest.mock import patch
from hunter350.evidence_pipeline import process_evidence_package

class EvidencePipelineTests(unittest.TestCase):
    def test_incomplete_package_does_not_send_email(self):
        package={"packages":[{"validator":"ssrf","impact_type":"ssrf","evidence":{},"class_proof":{}}]}
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"p.json"; p.write_text(json.dumps(package))
            with patch("hunter350.evidence_pipeline.send_detailed_report") as send, patch.dict("os.environ",{"HUNTER350_RESEARCH_STATE":str(Path(tmp)/"state.json")}):
                self.assertEqual(process_evidence_package(str(p)),0)
                send.assert_not_called()

if __name__=="__main__": unittest.main()
