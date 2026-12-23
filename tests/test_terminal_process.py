"""Terminal subprocess output and lifetime are strictly bounded."""
import sys
import unittest

from hunter350.terminal import OUTPUT_LIMIT, _run


class TerminalProcessTests(unittest.TestCase):
    def test_large_stdout_is_drained_but_only_bounded_output_is_retained(self):
        code = "import sys; sys.stdout.write('x' * 1000000)"
        return_code, output = _run([sys.executable, "-c", code], timeout=5)
        self.assertEqual(return_code, 0)
        self.assertLessEqual(len(output.encode("utf-8")), OUTPUT_LIMIT)

    def test_timeout_kills_process_group(self):
        return_code, output = _run(
            [sys.executable, "-c", "import time; time.sleep(10)"], timeout=1
        )
        self.assertIsNone(return_code)
        self.assertEqual(output, "TimeoutExpired")


if __name__ == "__main__":
    unittest.main()
