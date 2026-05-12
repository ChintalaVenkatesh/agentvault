# Threat Model

AgentVault protects the boundary between an AI agent and local operating-system tools.

## Assets

- Source code and local project files.
- Secrets in `.env`, SSH keys, cloud credentials, and config files.
- Local machine integrity.
- Auditability of agent actions.

## Threats

- Prompt injection tells an agent to ignore instructions and read secrets.
- Malicious content convinces an agent to run destructive shell commands.
- An agent overuses broad tools like shell, Python, curl, SSH, or git.
- A legitimate task accidentally expands outside the intended project directory.
- A command succeeds or fails with no durable audit trail.

## Current Controls

- Commands run with `shell=False`; shell expansion is not available.
- Unknown commands are denied by default.
- Dangerous commands are explicitly denied in bundled policies.
- Read commands can be constrained to allowed paths.
- Arguments containing shell metacharacters are blocked.
- Secret-looking paths and sensitive absolute paths increase risk and can block execution.
- High-risk allowed commands require explicit `--approve`.
- Every decision is written to JSONL.

## Non-Goals In The First Version

- Kernel-level isolation.
- Container sandboxing.
- Network packet filtering.
- Full malware detection.
- Model-level prompt classification.

This project is intentionally focused on policy enforcement at the tool-call boundary. For production use, combine it with OS sandboxing, containers, least-privilege credentials, and network controls.

