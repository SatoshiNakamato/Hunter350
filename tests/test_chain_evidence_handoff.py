"""Chain component evidence hand-off must preserve the selected program policy/scope."""
import unittest
from unittest.mock import patch

from hunter350.autonomous import _process_chain_component_evidence


class ChainEvidenceHandoffTests(unittest.TestCase):
    def test_chain_component_handoff_passes_program_to_full_evidence_gate(self):
        program = {"handle": "sample-program", "policy": "automated testing allowed"}
        rows = [{"url": "https://app.example/api/fetch", "scope_reference": "scope-a"}]
        with patch("hunter350.autonomous.process_live_evidence_results",
                   return_value={"validated": 1, "pending": 0}) as gate:
            result = _process_chain_component_evidence(rows, program)
        self.assertEqual(result["validated"], 1)
        gate.assert_called_once_with(rows, "sample-program", program=program)


if __name__ == "__main__":
    unittest.main()
