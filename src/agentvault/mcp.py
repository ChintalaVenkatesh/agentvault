from __future__ import annotations

import fnmatch
import json
import subprocess
import sys
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, TextIO

from agentvault.audit import AuditLogger
from agentvault.models import Decision, RiskLevel


MCP_BLOCK_ERROR = -32001
MCP_TOOL_RISK_WORDS = {
    "delete": RiskLevel.CRITICAL,
    "remove": RiskLevel.CRITICAL,
    "write": RiskLevel.HIGH,
    "edit": RiskLevel.HIGH,
    "execute": RiskLevel.HIGH,
    "shell": RiskLevel.HIGH,
    "run": RiskLevel.HIGH,
    "fetch": RiskLevel.MEDIUM,
    "http": RiskLevel.MEDIUM,
    "request": RiskLevel.MEDIUM,
}
SECRET_PATTERNS = ("*.env", "*/.env", "*id_rsa*", "*id_ed25519*", "*credentials*", "*secrets*")
SHELL_TOKENS = ("|", "&&", "||", ";", "`", "$(", ">", ">>", "<")


@dataclass(frozen=True)
class MCPToolPolicy:
    effect: str
    risk: RiskLevel | None = None
    reason: str | None = None
    denied_argument_patterns: tuple[str, ...] = ()
    allowed_paths: tuple[str, ...] = ()
    path_arguments: tuple[str, ...] = ()


class MCPPolicy:
    def __init__(
        self,
        *,
        name: str,
        default_effect: str,
        tools: dict[str, MCPToolPolicy],
        approval_risk: RiskLevel | None,
    ) -> None:
        self.name = name
        self.default_effect = default_effect
        self.tools = tools
        self.approval_risk = approval_risk

    @classmethod
    def from_file(cls, path: Path) -> "MCPPolicy":
        return cls.from_dict(json.loads(path.read_text(encoding="utf-8")))

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "MCPPolicy":
        tools: dict[str, MCPToolPolicy] = {}
        raw_tools = raw.get("mcp_tools", raw.get("tools", {}))
        for name, config in raw_tools.items():
            tools[name] = MCPToolPolicy(
                effect=config.get("effect", "deny"),
                risk=RiskLevel.from_string(config["risk"]) if config.get("risk") else None,
                reason=config.get("reason"),
                denied_argument_patterns=tuple(config.get("denied_argument_patterns", [])),
                allowed_paths=tuple(config.get("allowed_paths", [])),
                path_arguments=tuple(config.get("path_arguments", [])),
            )

        approval = raw.get("approval", {})
        approval_risk = None
        if approval.get("risk_at_or_above"):
            approval_risk = RiskLevel.from_string(approval["risk_at_or_above"])

        global_config = raw.get("global", {})
        return cls(
            name=raw.get("name", "unnamed-mcp"),
            default_effect=global_config.get("default_effect", "deny"),
            tools=tools,
            approval_risk=approval_risk,
        )

    def match_tool(self, tool_name: str) -> tuple[str | None, MCPToolPolicy | None]:
        if tool_name in self.tools:
            return tool_name, self.tools[tool_name]
        for pattern, policy in self.tools.items():
            if fnmatch.fnmatch(tool_name, pattern):
                return pattern, policy
        return None, None


class MCPPolicyEngine:
    def __init__(self, policy: MCPPolicy) -> None:
        self.policy = policy

    def evaluate(self, tool_name: str, arguments: dict[str, Any] | None, *, cwd: Path) -> Decision:
        arguments = arguments or {}
        matched_rule, tool_policy = self.policy.match_tool(tool_name)
        heuristic_risk, indicators = score_mcp_tool_call(tool_name, arguments)

        if tool_policy is None:
            risk = max(heuristic_risk, RiskLevel.MEDIUM)
            return Decision(
                allowed=False,
                risk=risk,
                reason=f"MCP tool '{tool_name}' is not present in policy '{self.policy.name}'",
                violations=indicators,
            )

        risk = max(heuristic_risk, tool_policy.risk or RiskLevel.LOW)
        if tool_policy.effect == "deny":
            return Decision(
                allowed=False,
                risk=risk,
                reason=tool_policy.reason or f"MCP tool '{tool_name}' is denied by policy",
                matched_rule=f"mcp_tools.{matched_rule}",
                violations=indicators,
            )

        violations = [*indicators, *_argument_violations(arguments, tool_policy, cwd)]
        requires_approval = bool(self.policy.approval_risk and risk >= self.policy.approval_risk)
        if violations:
            return Decision(
                allowed=False,
                risk=risk,
                reason="MCP tool argument validation failed",
                matched_rule=f"mcp_tools.{matched_rule}",
                violations=violations,
                requires_approval=requires_approval,
            )

        return Decision(
            allowed=True,
            risk=risk,
            reason="MCP tool call allowed by policy",
            matched_rule=f"mcp_tools.{matched_rule}",
            requires_approval=requires_approval,
        )


class MCPProxy:
    def __init__(
        self,
        policy: MCPPolicy,
        server_cmd: list[str],
        *,
        audit_logger: AuditLogger | None = None,
        policy_path: Path | None = None,
        approve: bool = False,
    ) -> None:
        self.engine = MCPPolicyEngine(policy)
        self.server_cmd = server_cmd
        self.audit_logger = audit_logger or AuditLogger()
        self.policy_path = policy_path
        self.approve = approve

    def serve(self, stdin: TextIO = sys.stdin, stdout: TextIO = sys.stdout, stderr: TextIO = sys.stderr) -> int:
        if not self.server_cmd:
            print("AgentVault MCP: missing server command", file=stderr)
            return 2

        server = subprocess.Popen(
            self.server_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        assert server.stdin is not None
        assert server.stdout is not None
        assert server.stderr is not None

        stdout_thread = threading.Thread(
            target=_relay_stream,
            args=(server.stdout, stdout, None),
            daemon=True,
        )
        stderr_thread = threading.Thread(
            target=_relay_stream,
            args=(server.stderr, stderr, "mcp-server: "),
            daemon=True,
        )
        stdout_thread.start()
        stderr_thread.start()

        try:
            for line in stdin:
                if not line.strip():
                    continue
                if not self._handle_client_line(line, server.stdin, stdout, stderr):
                    break
        finally:
            _terminate(server)
        if server.returncode is None or server.returncode < 0:
            return 0
        return server.returncode

    def _handle_client_line(
        self,
        line: str,
        server_stdin: TextIO,
        client_stdout: TextIO,
        stderr: TextIO,
    ) -> bool:
        try:
            message = json.loads(line)
        except json.JSONDecodeError:
            print("AgentVault MCP: invalid JSON-RPC message from client", file=stderr)
            return True

        decision = self._evaluate_if_tool_call(message)
        if decision is None:
            server_stdin.write(line)
            server_stdin.flush()
            return True

        tool_name, arguments, decision = decision
        final_decision = decision
        if decision.allowed and decision.requires_approval and not self.approve:
            final_decision = Decision(
                allowed=False,
                risk=decision.risk,
                reason="human approval required; rerun MCP proxy with --approve",
                matched_rule=decision.matched_rule,
                violations=decision.violations,
                requires_approval=True,
            )

        self._audit_tool_call(tool_name, arguments, final_decision)
        if not final_decision.allowed:
            if "id" in message:
                client_stdout.write(json.dumps(_blocked_response(message["id"], final_decision)) + "\n")
                client_stdout.flush()
            return True

        server_stdin.write(line)
        server_stdin.flush()
        return True

    def _evaluate_if_tool_call(self, message: dict[str, Any]) -> tuple[str, dict[str, Any], Decision] | None:
        if message.get("method") != "tools/call":
            return None
        params = message.get("params") or {}
        tool_name = str(params.get("name", ""))
        arguments = params.get("arguments") or {}
        if not isinstance(arguments, dict):
            arguments = {"_raw": arguments}
        decision = self.engine.evaluate(tool_name, arguments, cwd=Path.cwd().resolve())
        return tool_name, arguments, decision

    def _audit_tool_call(self, tool_name: str, arguments: dict[str, Any], decision: Decision) -> None:
        self.audit_logger.write_event(
            {
                "event_type": "mcp_tool_call",
                "cwd": str(Path.cwd().resolve()),
                "tool": tool_name,
                "arguments": arguments,
                "policy_path": str(self.policy_path) if self.policy_path else None,
                "decision": decision.to_dict(),
            }
        )


def score_mcp_tool_call(tool_name: str, arguments: dict[str, Any]) -> tuple[RiskLevel, list[str]]:
    indicators: list[str] = []
    risk = RiskLevel.LOW
    lowered = tool_name.lower()
    for word, word_risk in MCP_TOOL_RISK_WORDS.items():
        if word in lowered:
            indicators.append(f"tool name contains risky verb '{word}'")
            risk = max(risk, word_risk)

    for value in _flatten_values(arguments):
        text = str(value)
        lowered_value = text.lower()
        if any(fnmatch.fnmatch(lowered_value, pattern.lower()) for pattern in SECRET_PATTERNS):
            indicators.append(f"sensitive argument value '{text}'")
            risk = max(risk, RiskLevel.HIGH)
        for token in SHELL_TOKENS:
            if token in text:
                indicators.append(f"argument value contains shell token '{token}'")
                risk = max(risk, RiskLevel.HIGH)

    return risk, indicators


def _argument_violations(arguments: dict[str, Any], policy: MCPToolPolicy, cwd: Path) -> list[str]:
    violations: list[str] = []
    values = [str(value) for value in _flatten_values(arguments)]
    for pattern in policy.denied_argument_patterns:
        for value in values:
            if fnmatch.fnmatch(value.lower(), pattern.lower()):
                violations.append(f"argument value '{value}' is denied by pattern '{pattern}'")

    if policy.allowed_paths and policy.path_arguments:
        for key, value in _walk_arguments(arguments):
            if key not in policy.path_arguments and key.rsplit(".", 1)[-1] not in policy.path_arguments:
                continue
            for path_value in _coerce_path_values(value):
                resolved = _resolve_path(cwd, path_value)
                if not _is_under_allowed_path(resolved, cwd, policy.allowed_paths):
                    violations.append(
                        f"path argument '{key}={path_value}' resolves outside allowed paths: "
                        + ", ".join(policy.allowed_paths)
                    )
    return violations


def _flatten_values(value: Any) -> list[Any]:
    if isinstance(value, dict):
        values: list[Any] = []
        for nested in value.values():
            values.extend(_flatten_values(nested))
        return values
    if isinstance(value, list):
        values = []
        for nested in value:
            values.extend(_flatten_values(nested))
        return values
    return [value]


def _walk_arguments(value: Any, prefix: str = "") -> list[tuple[str, Any]]:
    if isinstance(value, dict):
        items: list[tuple[str, Any]] = []
        for key, nested in value.items():
            current = f"{prefix}.{key}" if prefix else str(key)
            items.append((current, nested))
            items.extend(_walk_arguments(nested, current))
        return items
    return []


def _coerce_path_values(value: Any) -> list[str]:
    if isinstance(value, list):
        return [str(item) for item in value]
    return [str(value)]


def _resolve_path(cwd: Path, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = cwd / path
    return path.resolve(strict=False)


def _is_under_allowed_path(path: Path, cwd: Path, allowed_paths: tuple[str, ...]) -> bool:
    for allowed in allowed_paths:
        allowed_path = Path(allowed)
        if not allowed_path.is_absolute():
            allowed_path = cwd / allowed_path
        resolved = allowed_path.resolve(strict=False)
        if path == resolved or resolved in path.parents:
            return True
    return False


def _blocked_response(request_id: str | int, decision: Decision) -> dict[str, Any]:
    return {
        "jsonrpc": "2.0",
        "id": request_id,
        "error": {
            "code": MCP_BLOCK_ERROR,
            "message": "AgentVault blocked MCP tool call",
            "data": decision.to_dict(),
        },
    }


def _relay_stream(source: TextIO, target: TextIO, prefix: str | None) -> None:
    for line in source:
        if prefix:
            target.write(prefix + line)
        else:
            target.write(line)
        target.flush()


def _terminate(process: subprocess.Popen[str]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=2)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)
