from __future__ import annotations

from pathlib import Path

from agentvault.models import CommandRequest, RiskLevel


DANGEROUS_COMMANDS = {
    "bash",
    "chmod",
    "chown",
    "curl",
    "dd",
    "git",
    "mkfs",
    "nc",
    "netcat",
    "python",
    "python3",
    "rm",
    "scp",
    "sh",
    "ssh",
    "sudo",
    "wget",
}

DESTRUCTIVE_FLAGS = {
    "--force",
    "--recursive",
    "-f",
    "-rf",
    "-fr",
    "-r",
}

SECRET_PATTERNS = {
    ".env",
    "id_rsa",
    "id_ed25519",
    "credentials",
    "secrets",
    ".aws",
    ".ssh",
}

SHELL_METACHARS = {"|", "&&", "||", ";", "`", "$(", ">", ">>", "<"}


def score_request(request: CommandRequest) -> tuple[RiskLevel, list[str]]:
    """Return a coarse risk score based on command intent and arguments."""
    indicators: list[str] = []
    command = request.command
    args = request.argv[1:]

    if command in DANGEROUS_COMMANDS:
        indicators.append(f"command '{command}' is commonly high-impact")

    if command == "rm":
        indicators.append("deletes files")

    if command in {"curl", "wget", "ssh", "scp", "nc", "netcat"}:
        indicators.append("network access or remote execution")

    if any(flag in DESTRUCTIVE_FLAGS for flag in args):
        indicators.append("destructive flag detected")

    joined = " ".join(request.argv)
    for token in SHELL_METACHARS:
        if token in joined:
            indicators.append(f"shell metacharacter '{token}' detected")

    for arg in args:
        lower = arg.lower()
        if any(pattern in lower for pattern in SECRET_PATTERNS):
            indicators.append(f"sensitive path pattern in '{arg}'")
        if _looks_like_absolute_sensitive_path(arg):
            indicators.append(f"absolute sensitive path '{arg}'")

    if command in {"rm", "dd", "mkfs"}:
        return RiskLevel.CRITICAL, indicators
    if len(indicators) >= 2:
        return RiskLevel.HIGH, indicators
    if indicators:
        return RiskLevel.MEDIUM, indicators
    return RiskLevel.LOW, indicators


def _looks_like_absolute_sensitive_path(value: str) -> bool:
    path = Path(value)
    if not path.is_absolute():
        return False
    return str(path).startswith(("/etc", "/var", "/usr", "/bin", "/sbin", "/System"))

