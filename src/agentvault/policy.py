from __future__ import annotations

import fnmatch
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agentvault.models import CommandRequest, Decision, RiskLevel
from agentvault.risk import score_request


READ_PATH_COMMANDS = {"cat", "grep", "head", "ls", "tail", "wc"}


@dataclass(frozen=True)
class CommandPolicy:
    effect: str
    risk: RiskLevel | None = None
    reason: str | None = None
    allowed_paths: tuple[str, ...] = ()
    denied_args: tuple[str, ...] = ()
    allowed_args: tuple[str, ...] = ()


class Policy:
    def __init__(
        self,
        *,
        name: str,
        default_effect: str,
        commands: dict[str, CommandPolicy],
        approval_risk: RiskLevel | None,
        max_args: int,
        deny_shell_metacharacters: bool,
    ) -> None:
        self.name = name
        self.default_effect = default_effect
        self.commands = commands
        self.approval_risk = approval_risk
        self.max_args = max_args
        self.deny_shell_metacharacters = deny_shell_metacharacters

    @classmethod
    def from_file(cls, path: Path) -> "Policy":
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls.from_dict(raw)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Policy":
        global_config = raw.get("global", {})
        commands: dict[str, CommandPolicy] = {}
        for name, config in raw.get("commands", {}).items():
            commands[name] = CommandPolicy(
                effect=config.get("effect", "deny"),
                risk=RiskLevel.from_string(config["risk"]) if config.get("risk") else None,
                reason=config.get("reason"),
                allowed_paths=tuple(config.get("allowed_paths", [])),
                denied_args=tuple(config.get("denied_args", [])),
                allowed_args=tuple(config.get("allowed_args", [])),
            )

        approval = raw.get("approval", {})
        approval_risk = None
        if approval.get("risk_at_or_above"):
            approval_risk = RiskLevel.from_string(approval["risk_at_or_above"])

        return cls(
            name=raw.get("name", "unnamed"),
            default_effect=global_config.get("default_effect", "deny"),
            commands=commands,
            approval_risk=approval_risk,
            max_args=int(global_config.get("max_args", 20)),
            deny_shell_metacharacters=bool(global_config.get("deny_shell_metacharacters", True)),
        )


class PolicyEngine:
    def __init__(self, policy: Policy) -> None:
        self.policy = policy

    def evaluate(self, request: CommandRequest) -> Decision:
        if not request.argv:
            return Decision(False, RiskLevel.LOW, "no command provided")

        heuristic_risk, indicators = score_request(request)
        violations: list[str] = list(indicators)

        if len(request.argv) - 1 > self.policy.max_args:
            violations.append(f"too many arguments: max is {self.policy.max_args}")

        if self.policy.deny_shell_metacharacters:
            shell_violations = _shell_metacharacter_violations(request.argv)
            violations.extend(shell_violations)

        command_policy = self.policy.commands.get(request.command)
        if command_policy is None:
            risk = max(heuristic_risk, RiskLevel.MEDIUM)
            return Decision(
                allowed=False,
                risk=risk,
                reason=f"command '{request.command}' is not present in policy '{self.policy.name}'",
                violations=violations,
            )

        risk = max(heuristic_risk, command_policy.risk or RiskLevel.LOW)
        matched_rule = f"commands.{request.command}"

        if command_policy.effect == "deny":
            return Decision(
                allowed=False,
                risk=risk,
                reason=command_policy.reason or f"command '{request.command}' is denied by policy",
                matched_rule=matched_rule,
                violations=violations,
            )

        arg_violations = self._validate_args(request, command_policy)
        violations.extend(arg_violations)

        requires_approval = bool(self.policy.approval_risk and risk >= self.policy.approval_risk)
        if violations:
            return Decision(
                allowed=False,
                risk=risk,
                reason="policy validation failed",
                matched_rule=matched_rule,
                violations=violations,
                requires_approval=requires_approval,
            )

        return Decision(
            allowed=True,
            risk=risk,
            reason="allowed by policy",
            matched_rule=matched_rule,
            requires_approval=requires_approval,
        )

    def _validate_args(self, request: CommandRequest, command_policy: CommandPolicy) -> list[str]:
        violations: list[str] = []
        args = request.argv[1:]

        for pattern in command_policy.denied_args:
            for arg in args:
                if fnmatch.fnmatch(arg, pattern):
                    violations.append(f"argument '{arg}' is denied by pattern '{pattern}'")

        if command_policy.allowed_args:
            for arg in args:
                if arg.startswith("-") and not _matches_any(arg, command_policy.allowed_args):
                    violations.append(f"flag '{arg}' is not allowed for command '{request.command}'")

        if request.command in READ_PATH_COMMANDS and command_policy.allowed_paths:
            for path_arg in _path_like_args(args):
                resolved = _resolve_inside_cwd(request.cwd, path_arg)
                if not _is_under_allowed_path(resolved, request.cwd, command_policy.allowed_paths):
                    violations.append(
                        f"path '{path_arg}' resolves outside allowed paths: "
                        + ", ".join(command_policy.allowed_paths)
                    )

        return violations


def _shell_metacharacter_violations(argv: list[str]) -> list[str]:
    violations: list[str] = []
    for arg in argv:
        for token in ("|", "&&", "||", ";", "`", "$(", ">", ">>", "<"):
            if token in arg:
                violations.append(f"argument '{arg}' contains shell token '{token}'")
    return violations


def _path_like_args(args: list[str]) -> list[str]:
    paths: list[str] = []
    skip_next = False
    for arg in args:
        if skip_next:
            skip_next = False
            continue
        if arg in {"-e", "--regexp", "-m", "--max-count"}:
            skip_next = True
            continue
        if arg.startswith("-"):
            continue
        paths.append(arg)
    return paths


def _resolve_inside_cwd(cwd: Path, value: str) -> Path:
    path = Path(value)
    if not path.is_absolute():
        path = cwd / path
    return path.resolve(strict=False)


def _is_under_allowed_path(path: Path, cwd: Path, allowed_paths: tuple[str, ...]) -> bool:
    for allowed in allowed_paths:
        allowed_path = Path(allowed)
        if not allowed_path.is_absolute():
            allowed_path = cwd / allowed_path
        allowed_resolved = allowed_path.resolve(strict=False)
        if path == allowed_resolved or allowed_resolved in path.parents:
            return True
    return False


def _matches_any(value: str, patterns: tuple[str, ...]) -> bool:
    return any(fnmatch.fnmatch(value, pattern) for pattern in patterns)

