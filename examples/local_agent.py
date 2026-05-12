"""Minimal example of routing a local agent's shell tool through AgentVault.

Run:
    python3 examples/local_agent.py "list files"
    python3 examples/local_agent.py "delete logs"
"""

from __future__ import annotations

import subprocess
import sys


def secure_shell(command: list[str]) -> str:
    completed = subprocess.run(
        ["agentvault", "run", "--", *command],
        text=True,
        capture_output=True,
        check=False,
    )
    return completed.stdout + completed.stderr


def toy_agent(user_request: str) -> str:
    lowered = user_request.lower()
    if "delete" in lowered:
        return secure_shell(["rm", "logs.txt"])
    if "read" in lowered:
        return secure_shell(["cat", "README.md"])
    return secure_shell(["ls", "-la"])


if __name__ == "__main__":
    prompt = " ".join(sys.argv[1:]) or "list files"
    print(toy_agent(prompt))

