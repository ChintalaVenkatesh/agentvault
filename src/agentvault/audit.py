from __future__ import annotations

import json
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agentvault.models import CommandRequest, Decision


DEFAULT_AUDIT_PATH = Path(".agentvault/audit.jsonl")


class AuditLogger:
    def __init__(self, path: Path | None = None) -> None:
        self.path = path or DEFAULT_AUDIT_PATH

    def write(
        self,
        request: CommandRequest,
        decision: Decision,
        *,
        exit_code: int | None = None,
        execution_ms: int | None = None,
    ) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        event: dict[str, Any] = {
            "event_type": "command",
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "pid": os.getpid(),
            "cwd": str(request.cwd),
            "argv": request.argv,
            "command": request.command,
            "policy_path": str(request.policy_path) if request.policy_path else None,
            "decision": decision.to_dict(),
            "exit_code": exit_code,
            "execution_ms": execution_ms,
        }
        self.write_event(event)

    def write_event(self, event: dict[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        event.setdefault("timestamp", datetime.now(timezone.utc).isoformat())
        event.setdefault("pid", os.getpid())
        with self.path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(event, sort_keys=True) + "\n")

    def tail(self, limit: int = 20) -> list[dict[str, Any]]:
        if not self.path.exists():
            return []
        lines = self.path.read_text(encoding="utf-8").splitlines()[-limit:]
        return [json.loads(line) for line in lines if line.strip()]
