"""Guard: the 512 MiB memory workflow must trigger on every test module
it executes, so editing such a test cannot silently skip the job."""
import fnmatch
import pathlib
import re
import unittest

_WORKFLOW = (pathlib.Path(__file__).resolve().parent.parent
             / ".github" / "workflows" / "memory-512mb-e2e.yml")


class MemoryWorkflowPathTests(unittest.TestCase):
    def test_every_executed_suite_is_a_workflow_trigger(self):
        text = _WORKFLOW.read_text(encoding="utf-8")
        paths_block = re.search(r"paths:\n((?:\s+- .*\n)+)", text)
        self.assertIsNotNone(paths_block, "workflow paths block not found")
        patterns = re.findall(r'-\s+"?([^"\n]+)"?', paths_block.group(1))
        executed = sorted(set(re.findall(r"tests\.([a-z0-9_]+)", text)))
        self.assertTrue(executed, "no executed suites found in workflow")
        for module in executed:
            path = f"tests/{module}.py"
            self.assertTrue(
                any(fnmatch.fnmatch(path, pattern) for pattern in patterns),
                f"{path} is executed by the 512 MiB workflow but no "
                f"paths: trigger matches it")


if __name__ == "__main__":
    unittest.main()
