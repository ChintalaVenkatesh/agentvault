# AgentVault

AgentVault is a policy-enforced command sandbox for local AI agents.

![AgentVault terminal diagram](docs/agentvault-terminal.svg)

It solves a common agent-security problem: once an agent can use tools, it can also misuse tools. AgentVault sits between the agent and the operating system, checks every command against a deny-by-default policy, scores risk, and writes an audit trail before anything executes.

```text
User -> AI Agent -> agentvault run -- <command> -> Policy Engine -> Real Command
```

## Why This Exists

Local agents often get access to shell tools for file search, test execution, scraping, git operations, and automation. That creates practical risks:

- Prompt injection can convince an agent to read secrets or run destructive commands.
- Overpowered tools let simple tasks escalate into filesystem or network access.
- Tool calls are hard to review after the fact without structured audit logs.
- Most agent demos trust the model instead of constraining the action boundary.

AgentVault secures the action boundary.

## Features

- Deny-by-default command policies.
- `agentvault run -- ...` sandbox entrypoint for any local agent.
- Risk scoring for destructive commands, network egress, shell metacharacters, secret paths, and sensitive system paths.
- Path allowlists for read-only tools like `cat`, `grep`, `ls`, `head`, `tail`, and `wc`.
- Human approval gate for high-risk allowed commands.
- JSONL audit log for every allow, block, timeout, and execution result.
- Zero runtime dependencies.

## Terminal Flow

```text
AGENTVAULT // LOCAL AGENT SANDBOX

USER PROMPT
  "clean old logs and inspect the repo"

        |
        v

AI AGENT
  proposes: rm -rf logs/
  proposes: ls -la

        |
        v

AGENTVAULT POLICY GATE
  rm  -> BLOCK  risk=critical  destructive file operation
  ls  -> ALLOW  risk=low       readonly command

        |
        v

AUDIT LOG
  .agentvault/audit.jsonl
```

## Quick Start

```bash
cd agentvault
python3 -m pip install -e .
agentvault init
agentvault explain -- ls -la
agentvault run -- ls -la
agentvault run -- rm important.txt
agentvault audit --limit 5
```

Expected behavior:

```text
agentvault run -- ls -la
# allowed

agentvault run -- rm important.txt
# blocked: destructive file operations are disabled
```

## How To Use With Your Local Agent

If your agent currently does this:

```python
import subprocess

subprocess.run(["rm", "old.log"])
```

change it to route shell actions through AgentVault:

```python
import subprocess

subprocess.run(["agentvault", "run", "--", "rm", "old.log"])
```

Or create a small tool function:

```python
import subprocess


def secure_shell(command: list[str]) -> str:
    completed = subprocess.run(
        ["agentvault", "run", "--", *command],
        text=True,
        capture_output=True,
        check=False,
    )
    return completed.stdout + completed.stderr
```

Now any framework can use it: LangChain, CrewAI, AutoGen, OpenAI Agents SDK, custom agents, or a simple script. The agent does not need to understand security; it only gets access to the guarded command tool.

## Policy Example

```json
{
  "name": "default-readonly",
  "global": {
    "default_effect": "deny",
    "max_args": 20,
    "deny_shell_metacharacters": true
  },
  "approval": {
    "risk_at_or_above": "high"
  },
  "commands": {
    "ls": {
      "effect": "allow",
      "risk": "low",
      "allowed_paths": ["."],
      "allowed_args": ["-1", "-a", "-l", "-la", "-al", "-h"]
    },
    "rm": {
      "effect": "deny",
      "risk": "critical",
      "reason": "destructive file operations are disabled by the default policy"
    }
  }
}
```

## CLI

```bash
agentvault init
agentvault explain -- <command> [args...]
agentvault run -- <command> [args...]
agentvault audit --limit 20
agentvault report --output .agentvault/report.html
agentvault mcp wrap -- <mcp-server-command>
```

Use a custom policy:

```bash
agentvault --policy policies/agent-dev.json run -- pytest
```

Use a custom audit log:

```bash
agentvault --audit-log .agentvault/demo.jsonl run -- ls
```

## MCP Wrapper Mode

AgentVault can also wrap a stdio MCP server and enforce policy before `tools/call` reaches the real server.

```text
MCP Client -> AgentVault MCP Proxy -> MCP Server
```

Run a server through the proxy:

```bash
agentvault mcp wrap -- python3 examples/fake_mcp_server.py
```

Use the bundled MCP policy:

```bash
agentvault --policy policies/mcp-default.json mcp wrap -- python3 examples/fake_mcp_server.py
```

What it adds beyond basic MCP tool availability:

- Deny-by-default MCP tool calls.
- Wildcard policies like `*delete*`, `*shell*`, and `*fetch*`.
- Argument-level checks for paths, secrets, and shell tokens.
- JSON-RPC error responses when a tool call is blocked.
- Audit events with `event_type=mcp_tool_call`.

See [docs/mcp-wrapper.md](docs/mcp-wrapper.md).

## Security Report Dashboard

Generate a local HTML dashboard from the audit log:

```bash
agentvault report --output .agentvault/report.html
```

Generate machine-readable JSON:

```bash
agentvault report --format json --output .agentvault/report.json
```

The dashboard shows total actions, allowed vs blocked calls, risk distribution, top targets, block reasons, and recent command/MCP events.

## Audit Event

Each event is JSONL:

```json
{
  "timestamp": "2026-05-12T10:00:00+00:00",
  "cwd": "/repo",
  "argv": ["rm", "important.txt"],
  "command": "rm",
  "decision": {
    "allowed": false,
    "risk": "critical",
    "reason": "destructive file operations are disabled by the default policy",
    "matched_rule": "commands.rm",
    "violations": ["deletes files"],
    "requires_approval": true
  },
  "exit_code": null
}
```

## Roadmap

- Python SDK decorator for securing agent tool functions.
- HTTP gateway mode for non-Python agents.
- MCP server wrapper for securing MCP tools.
- Policy templates for coding agents, browser agents, and data-analysis agents.
- TUI review queue for human approval.
- OpenTelemetry export for agent traces.

## Resume Bullet

Built AgentVault, a framework-agnostic security sandbox for AI agents that intercepts local tool calls, enforces deny-by-default command policies, scores risky actions, blocks prompt-injection-driven command misuse, and records auditable JSONL traces.
