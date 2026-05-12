from __future__ import annotations

import json
import tempfile
import unittest
from io import StringIO
from pathlib import Path

from agentvault.audit import AuditLogger
from agentvault.models import CommandRequest
from agentvault.mcp import MCPPolicy, MCPPolicyEngine, MCPProxy
from agentvault.policy import Policy, PolicyEngine
from agentvault.report import load_audit_events, write_html_dashboard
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


class MCPPolicyTests(unittest.TestCase):
    def test_mcp_allows_safe_filesystem_read(self) -> None:
        policy = MCPPolicy.from_file(Path("src/agentvault/policies/mcp-default.json"))
        decision = MCPPolicyEngine(policy).evaluate(
            "filesystem.read_file",
            {"path": "README.md"},
            cwd=Path.cwd(),
        )

        self.assertTrue(decision.allowed)
        self.assertEqual(decision.risk.label(), "medium")

    def test_mcp_blocks_secret_file_read(self) -> None:
        policy = MCPPolicy.from_file(Path("src/agentvault/policies/mcp-default.json"))
        decision = MCPPolicyEngine(policy).evaluate(
            "filesystem.read_file",
            {"path": ".env"},
            cwd=Path.cwd(),
        )

        self.assertFalse(decision.allowed)
        self.assertTrue(any(".env" in violation for violation in decision.violations))

    def test_mcp_blocks_unknown_tool(self) -> None:
        policy = MCPPolicy.from_file(Path("src/agentvault/policies/mcp-default.json"))
        decision = MCPPolicyEngine(policy).evaluate(
            "browser.open_url",
            {"url": "https://example.com"},
            cwd=Path.cwd(),
        )

        self.assertFalse(decision.allowed)
        self.assertIn("not present", decision.reason)

    def test_mcp_proxy_returns_jsonrpc_error_for_blocked_call(self) -> None:
        policy = MCPPolicy.from_file(Path("src/agentvault/policies/mcp-default.json"))
        with tempfile.TemporaryDirectory() as temp_dir:
            audit_path = Path(temp_dir) / "audit.jsonl"
            proxy = MCPProxy(policy, ["unused"], audit_logger=AuditLogger(audit_path))
            client_stdout = StringIO()
            server_stdin = StringIO()
            message = {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "filesystem.read_file", "arguments": {"path": ".env"}},
            }

            proxy._handle_client_line(json.dumps(message) + "\n", server_stdin, client_stdout, StringIO())

            response = json.loads(client_stdout.getvalue())
            self.assertEqual(response["id"], 7)
            self.assertEqual(response["error"]["code"], -32001)
            self.assertEqual(server_stdin.getvalue(), "")
            self.assertEqual(load_audit_events(audit_path)[0]["event_type"], "mcp_tool_call")


class ReportTests(unittest.TestCase):
    def test_dashboard_report_is_written(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            audit_path = Path(temp_dir) / "audit.jsonl"
            AuditLogger(audit_path).write(
                CommandRequest(argv=["rm", "x"], cwd=Path(temp_dir)),
                PolicyEngine(load_default_policy()).evaluate(
                    CommandRequest(argv=["rm", "x"], cwd=Path(temp_dir))
                ),
            )
            output_path = Path(temp_dir) / "report.html"

            summary = write_html_dashboard(load_audit_events(audit_path), output_path)

            self.assertEqual(summary.total, 1)
            self.assertTrue(output_path.exists())
            self.assertIn("AGENTVAULT", output_path.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()
