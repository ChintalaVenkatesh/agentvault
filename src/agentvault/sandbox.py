from __future__ import annotations

import subprocess
import time
from dataclasses import dataclass
from pathlib import Path

from agentvault.audit import AuditLogger
from agentvault.models import CommandRequest, Decision
from agentvault.policy import Policy, PolicyEngine


@dataclass(frozen=True)
class SandboxResult:
    decision: Decision
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    execution_ms: int | None = None


class Sandbox:
    def __init__(
        self,
        policy: Policy,
        *,
        audit_logger: AuditLogger | None = None,
        policy_path: Path | None = None,
    ) -> None:
        self.engine = PolicyEngine(policy)
        self.audit_logger = audit_logger or AuditLogger()
        self.policy_path = policy_path

    def run(
        self,
        argv: list[str],
        *,
        cwd: Path | None = None,
        timeout: int = 30,
        require_approval: bool = False,
    ) -> SandboxResult:
        request = CommandRequest(argv=argv, cwd=(cwd or Path.cwd()).resolve(), policy_path=self.policy_path)
        decision = self.engine.evaluate(request)

        if not decision.allowed:
            self.audit_logger.write(request, decision)
            return SandboxResult(decision=decision, exit_code=None)

        if decision.requires_approval and not require_approval:
            blocked = Decision(
                allowed=False,
                risk=decision.risk,
                reason="human approval required; rerun with --approve to execute",
                matched_rule=decision.matched_rule,
                violations=decision.violations,
                requires_approval=True,
            )
            self.audit_logger.write(request, blocked)
            return SandboxResult(decision=blocked, exit_code=None)

        started = time.perf_counter()
        try:
            completed = subprocess.run(
                argv,
                cwd=request.cwd,
                capture_output=True,
                text=True,
                timeout=timeout,
                check=False,
                shell=False,
            )
        except FileNotFoundError as exc:
            execution_ms = int((time.perf_counter() - started) * 1000)
            blocked = Decision(
                allowed=False,
                risk=decision.risk,
                reason=f"executable not found: {argv[0]}",
                matched_rule=decision.matched_rule,
                violations=[*decision.violations, str(exc)],
                requires_approval=decision.requires_approval,
            )
            self.audit_logger.write(request, blocked, execution_ms=execution_ms)
            return SandboxResult(decision=blocked, exit_code=None, execution_ms=execution_ms)
        except subprocess.TimeoutExpired:
            execution_ms = int((time.perf_counter() - started) * 1000)
            blocked = Decision(
                allowed=False,
                risk=decision.risk,
                reason=f"command timed out after {timeout}s",
                matched_rule=decision.matched_rule,
                violations=decision.violations,
                requires_approval=decision.requires_approval,
            )
            self.audit_logger.write(request, blocked, execution_ms=execution_ms)
            return SandboxResult(decision=blocked, exit_code=None, execution_ms=execution_ms)
        execution_ms = int((time.perf_counter() - started) * 1000)
        self.audit_logger.write(
            request,
            decision,
            exit_code=completed.returncode,
            execution_ms=execution_ms,
        )
        return SandboxResult(
            decision=decision,
            exit_code=completed.returncode,
            stdout=completed.stdout,
            stderr=completed.stderr,
            execution_ms=execution_ms,
        )
