from __future__ import annotations

import argparse
import importlib.resources
import json
import shutil
import sys
from pathlib import Path

from agentvault.audit import AuditLogger, DEFAULT_AUDIT_PATH
from agentvault.models import CommandRequest
from agentvault.mcp import MCPPolicy, MCPProxy
from agentvault.policy import Policy, PolicyEngine
from agentvault.report import load_audit_events, write_html_dashboard, write_json_report
from agentvault.sandbox import Sandbox


DEFAULT_POLICY_RESOURCE = "default.json"
DEFAULT_MCP_POLICY_RESOURCE = "mcp-default.json"


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.handler(args)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="agentvault",
        description="Policy-enforced command sandbox for local AI agents.",
    )
    parser.add_argument(
        "--policy",
        type=Path,
        default=None,
        help="Path to AgentVault policy JSON.",
    )
    parser.add_argument(
        "--audit-log",
        type=Path,
        default=DEFAULT_AUDIT_PATH,
        help="Path to JSONL audit log.",
    )

    subparsers = parser.add_subparsers(dest="command", required=True)

    init_parser = subparsers.add_parser("init", help="Create a starter policy in the current project.")
    init_parser.add_argument("--force", action="store_true", help="Overwrite an existing policy file.")
    init_parser.set_defaults(handler=handle_init)

    run_parser = subparsers.add_parser("run", help="Evaluate and execute a command through the sandbox.")
    run_parser.add_argument("--approve", action="store_true", help="Allow execution when policy requires approval.")
    run_parser.add_argument("--timeout", type=int, default=30, help="Execution timeout in seconds.")
    run_parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command and arguments to execute.")
    run_parser.set_defaults(handler=handle_run)

    explain_parser = subparsers.add_parser("explain", help="Explain whether a command would be allowed.")
    explain_parser.add_argument("cmd", nargs=argparse.REMAINDER, help="Command and arguments to evaluate.")
    explain_parser.set_defaults(handler=handle_explain)

    audit_parser = subparsers.add_parser("audit", help="Show recent audit events.")
    audit_parser.add_argument("--limit", type=int, default=20, help="Number of events to show.")
    audit_parser.set_defaults(handler=handle_audit)

    report_parser = subparsers.add_parser("report", help="Generate a security dashboard from audit logs.")
    report_parser.add_argument(
        "--format",
        choices=("html", "json"),
        default="html",
        help="Report output format.",
    )
    report_parser.add_argument(
        "--output",
        type=Path,
        default=Path(".agentvault/report.html"),
        help="Report output path.",
    )
    report_parser.set_defaults(handler=handle_report)

    mcp_parser = subparsers.add_parser("mcp", help="MCP security proxy commands.")
    mcp_subparsers = mcp_parser.add_subparsers(dest="mcp_command", required=True)
    wrap_parser = mcp_subparsers.add_parser("wrap", help="Wrap a stdio MCP server with AgentVault policy checks.")
    wrap_parser.add_argument("--approve", action="store_true", help="Allow high-risk MCP tool calls requiring approval.")
    wrap_parser.add_argument("server", nargs=argparse.REMAINDER, help="MCP server command to launch.")
    wrap_parser.set_defaults(handler=handle_mcp_wrap)

    return parser


def handle_init(args: argparse.Namespace) -> int:
    target = Path.cwd() / "agentvault.policy.json"
    if target.exists() and not args.force:
        print(f"Policy already exists: {target}", file=sys.stderr)
        print("Use --force to overwrite.", file=sys.stderr)
        return 1
    with importlib.resources.as_file(
        importlib.resources.files("agentvault.policies").joinpath(DEFAULT_POLICY_RESOURCE)
    ) as default_policy:
        shutil.copyfile(default_policy, target)
    print(f"Created {target}")
    return 0


def handle_run(args: argparse.Namespace) -> int:
    cmd = _clean_remainder(args.cmd)
    if not cmd:
        print("No command provided. Example: agentvault run -- ls -la", file=sys.stderr)
        return 2

    policy, policy_path = _load_policy(args.policy)
    sandbox = Sandbox(policy, audit_logger=AuditLogger(args.audit_log), policy_path=policy_path)
    result = sandbox.run(cmd, timeout=args.timeout, require_approval=args.approve)

    _print_decision(result.decision)
    if result.exit_code is None:
        return 126

    if result.stdout:
        print(result.stdout, end="")
    if result.stderr:
        print(result.stderr, end="", file=sys.stderr)
    return result.exit_code


def handle_explain(args: argparse.Namespace) -> int:
    cmd = _clean_remainder(args.cmd)
    if not cmd:
        print("No command provided. Example: agentvault explain -- cat README.md", file=sys.stderr)
        return 2

    policy, policy_path = _load_policy(args.policy)
    request = CommandRequest(
        argv=cmd,
        cwd=Path.cwd().resolve(),
        policy_path=policy_path,
    )
    decision = PolicyEngine(policy).evaluate(request)
    print(json.dumps(decision.to_dict(), indent=2, sort_keys=True))
    return 0 if decision.allowed else 126


def handle_audit(args: argparse.Namespace) -> int:
    logger = AuditLogger(args.audit_log)
    events = logger.tail(args.limit)
    for event in events:
        print(json.dumps(event, indent=2, sort_keys=True))
    return 0


def handle_report(args: argparse.Namespace) -> int:
    events = load_audit_events(args.audit_log)
    output = args.output
    if args.format == "json" and output == Path(".agentvault/report.html"):
        output = Path(".agentvault/report.json")

    if args.format == "json":
        summary = write_json_report(events, output)
    else:
        summary = write_html_dashboard(events, output)

    print(
        f"AgentVault report written to {summary.output_path} "
        f"(total={summary.total}, allowed={summary.allowed}, blocked={summary.blocked})"
    )
    return 0


def handle_mcp_wrap(args: argparse.Namespace) -> int:
    server = _clean_remainder(args.server)
    if not server:
        print("No MCP server command provided. Example: agentvault mcp wrap -- npx -y @modelcontextprotocol/server-filesystem .", file=sys.stderr)
        return 2

    policy, policy_path = _load_mcp_policy(args.policy)
    proxy = MCPProxy(
        policy,
        server,
        audit_logger=AuditLogger(args.audit_log),
        policy_path=policy_path,
        approve=args.approve,
    )
    return proxy.serve()


def _clean_remainder(values: list[str]) -> list[str]:
    if values and values[0] == "--":
        return values[1:]
    return values


def _load_policy(path: Path | None) -> tuple[Policy, Path | None]:
    if path is not None:
        return Policy.from_file(path), path
    with importlib.resources.as_file(
        importlib.resources.files("agentvault.policies").joinpath(DEFAULT_POLICY_RESOURCE)
    ) as default_policy:
        return Policy.from_file(default_policy), default_policy


def _load_mcp_policy(path: Path | None) -> tuple[MCPPolicy, Path | None]:
    if path is not None:
        return MCPPolicy.from_file(path), path
    with importlib.resources.as_file(
        importlib.resources.files("agentvault.policies").joinpath(DEFAULT_MCP_POLICY_RESOURCE)
    ) as default_policy:
        return MCPPolicy.from_file(default_policy), default_policy


def _print_decision(decision: object) -> None:
    payload = decision.to_dict()
    status = "ALLOW" if payload["allowed"] else "BLOCK"
    print(f"AgentVault: {status} risk={payload['risk']} reason={payload['reason']}", file=sys.stderr)
    if payload["violations"]:
        for violation in payload["violations"]:
            print(f"AgentVault: violation={violation}", file=sys.stderr)


if __name__ == "__main__":
    raise SystemExit(main())
