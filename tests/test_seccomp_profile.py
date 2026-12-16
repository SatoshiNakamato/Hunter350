"""Contract tests for the least-privilege Chromium user-namespace seccomp profile."""
import json
import unittest
from pathlib import Path


class ChromiumSeccompProfileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        path = Path(__file__).resolve().parents[1] / ".github" / "seccomp" / "chromium-userns.json"
        cls.profile = json.loads(path.read_text(encoding="utf-8"))

    def test_profile_keeps_default_deny_and_only_adds_namespace_syscalls(self):
        profile = self.profile
        self.assertEqual(profile["defaultAction"], "SCMP_ACT_ERRNO")
        self.assertEqual(profile["defaultErrnoRet"], 1)
        allowed = {
            name
            for rule in profile["syscalls"]
            if rule.get("action") == "SCMP_ACT_ALLOW"
            and not rule.get("includes")
            and not rule.get("excludes")
            for name in rule.get("names", [])
        }
        self.assertIn("clone", allowed)
        self.assertIn("setns", allowed)
        self.assertIn("unshare", allowed)
        self.assertNotIn("mount", allowed)
        self.assertNotIn("ptrace", allowed)
        self.assertNotIn("bpf", allowed)

    def test_sensitive_syscalls_remain_capability_gated(self):
        allowed_capabilities = {
            "ptrace": {"CAP_SYS_PTRACE"},
            # CAP_SYS_ADMIN is retained by the upstream Docker profile as
            # a compatibility fallback on kernels without CAP_BPF.
            "bpf": {"CAP_BPF", "CAP_SYS_ADMIN"},
            "mount": {"CAP_SYS_ADMIN"},
        }
        for syscall, capabilities in allowed_capabilities.items():
            rules = [
                rule for rule in self.profile["syscalls"]
                if syscall in rule.get("names", [])
                and rule.get("action") == "SCMP_ACT_ALLOW"
            ]
            self.assertTrue(rules, syscall)
            self.assertTrue(
                all(
                    capabilities.intersection(rule.get("includes", {}).get("caps", []))
                    for rule in rules
                ),
                f"{syscall} has an allow rule without an accepted capability",
            )

    def test_user_namespace_syscalls_do_not_require_sys_admin(self):
        for syscall in ("setns", "unshare"):
            rules = [
                rule for rule in self.profile["syscalls"]
                if syscall in rule.get("names", [])
                and rule.get("action") == "SCMP_ACT_ALLOW"
            ]
            self.assertTrue(rules, syscall)
            self.assertTrue(
                any("CAP_SYS_ADMIN" not in rule.get("includes", {}).get("caps", []) for rule in rules),
                syscall,
            )


if __name__ == "__main__":
    unittest.main()
