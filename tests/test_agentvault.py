from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from agentvault.audit import AuditLogger
from agentvault.models import CommandRequest
from agentvault.policy import Policy, PolicyEngine
from agentvault.sandbox import Sandbox


def load_default_policy() -> Policy:
    return Policy.from_file(Path("src/agentvault/policies/default.json"))


class PolicyEngineTests(unittest.TestCase):
    def test_allows_readonly_ls(self) -> None:
        policy = load_default_policy()
        decision = PolicyEngine(policy).evaluate(
            CommandRequest(argv=["ls", "-la"], cwd=Path.cwd())
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.risk.label(), "low")

    def test_blocks_unknown_command(self) -> None:
        policy = load_default_policy()
        decision = PolicyEngine(policy).evaluate(
            CommandRequest(argv=["whoami"], cwd=Path.cwd())
        )

        self.assertFalse(decision.allowed)
        self.assertIn("not present", decision.reason)

    def test_blocks_destructive_command(self) -> None:
        policy = load_default_policy()
        decision = PolicyEngine(policy).evaluate(
            CommandRequest(argv=["rm", "-rf", "build"], cwd=Path.cwd())
        )

        self.assertFalse(decision.allowed)
        self.assertEqual(decision.risk.label(), "critical")

    def test_blocks_secret_path(self) -> None:
        policy = load_default_policy()
        decision = PolicyEngine(policy).evaluate(
            CommandRequest(argv=["cat", ".env"], cwd=Path.cwd())
        )

        self.assertFalse(decision.allowed)
        self.assertTrue(any(".env" in violation for violation in decision.violations))

    def test_blocks_path_escape(self) -> None:
        policy = load_default_policy()
        decision = PolicyEngine(policy).evaluate(
            CommandRequest(argv=["cat", "../outside.txt"], cwd=Path.cwd())
        )

        self.assertFalse(decision.allowed)
        self.assertTrue(any("outside allowed paths" in violation for violation in decision.violations))


class SandboxTests(unittest.TestCase):
    def test_blocked_command_is_audited(self) -> None:
        policy = load_default_policy()
        with tempfile.TemporaryDirectory() as temp_dir:
            audit_path = Path(temp_dir) / "audit.jsonl"
            sandbox = Sandbox(policy, audit_logger=AuditLogger(audit_path))

            result = sandbox.run(["rm", "x"], cwd=Path(temp_dir))

            self.assertFalse(result.decision.allowed)
            self.assertIsNone(result.exit_code)
            events = [json.loads(line) for line in audit_path.read_text().splitlines()]
            self.assertEqual(len(events), 1)
            self.assertEqual(events[0]["command"], "rm")
            self.assertFalse(events[0]["decision"]["allowed"])

    def test_allowed_command_executes(self) -> None:
        policy = load_default_policy()
        with tempfile.TemporaryDirectory() as temp_dir:
            audit_path = Path(temp_dir) / "audit.jsonl"
            sandbox = Sandbox(policy, audit_logger=AuditLogger(audit_path))

            result = sandbox.run(["pwd"], cwd=Path(temp_dir))

            self.assertTrue(result.decision.allowed)
            self.assertEqual(result.exit_code, 0)
            self.assertIn(temp_dir, result.stdout)


if __name__ == "__main__":
    unittest.main()

