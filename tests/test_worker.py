import unittest
from unittest.mock import Mock

from hunter350.worker import run_worker


class WorkerTests(unittest.TestCase):
    def test_runs_immediately_then_waits_between_cycles(self):
        hunt = Mock(return_value=0)
        waits = []
        fixture_check = Mock(return_value={"status": "COMPLETED", "mode": "synthetic_contract_self_test", "classes_tested": 33, "classes_contracts_passed": 33, "reportable_findings": 0})
        result = run_worker(60, max_cycles=3, sleep_fn=waits.append, hunt_fn=hunt, fixture_self_test_fn=fixture_check)
        fixture_check.assert_called_once_with(program_authorized=True, scope_rechecked=True)
        self.assertEqual(result, 0)
        self.assertEqual(hunt.call_count, 3)
        self.assertEqual(waits, [60, 60])

    def test_recovers_from_cycle_exception(self):
        hunt = Mock(side_effect=[RuntimeError("temporary"), 0])
        waits = []
        fixture_check = Mock(return_value={"status": "COMPLETED", "mode": "synthetic_contract_self_test", "classes_tested": 33, "classes_contracts_passed": 33, "reportable_findings": 0})
        result = run_worker(60, max_cycles=2, sleep_fn=waits.append, hunt_fn=hunt, fixture_self_test_fn=fixture_check)
        self.assertEqual(result, 0)
        self.assertEqual(hunt.call_count, 2)
        self.assertEqual(waits, [60])


if __name__ == "__main__":
    unittest.main()
