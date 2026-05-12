from __future__ import annotations

from dataclasses import dataclass, field
from enum import IntEnum
from pathlib import Path
from typing import Any


class RiskLevel(IntEnum):
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def from_string(cls, value: str) -> "RiskLevel":
        normalized = value.strip().upper()
        try:
            return cls[normalized]
        except KeyError as exc:
            valid = ", ".join(level.name.lower() for level in cls)
            raise ValueError(f"Invalid risk level '{value}'. Expected one of: {valid}") from exc

    def label(self) -> str:
        return self.name.lower()


@dataclass(frozen=True)
class CommandRequest:
    argv: list[str]
    cwd: Path
    policy_path: Path | None = None

    @property
    def command(self) -> str:
        if not self.argv:
            return ""
        return Path(self.argv[0]).name


@dataclass(frozen=True)
class Decision:
    allowed: bool
    risk: RiskLevel
    reason: str
    matched_rule: str | None = None
    violations: list[str] = field(default_factory=list)
    requires_approval: bool = False

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "risk": self.risk.label(),
            "reason": self.reason,
            "matched_rule": self.matched_rule,
            "violations": self.violations,
            "requires_approval": self.requires_approval,
        }

