"""Tiny stdio MCP-like server for demonstrating AgentVault's MCP proxy.

This is intentionally small and only supports tools/list and tools/call.

Run through AgentVault:
    PYTHONPATH=src python3 -m agentvault.cli mcp wrap -- python3 examples/fake_mcp_server.py
"""

from __future__ import annotations

import json
import sys


TOOLS = [
    {
        "name": "filesystem.read_file",
        "description": "Read a file from the local workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
    {
        "name": "filesystem.delete_file",
        "description": "Delete a file from the local workspace.",
        "inputSchema": {
            "type": "object",
            "properties": {"path": {"type": "string"}},
            "required": ["path"],
        },
    },
]


def main() -> int:
    for line in sys.stdin:
        if not line.strip():
            continue
        message = json.loads(line)
        response = handle_message(message)
        if response is not None:
            print(json.dumps(response), flush=True)
    return 0


def handle_message(message: dict[str, object]) -> dict[str, object] | None:
    request_id = message.get("id")
    method = message.get("method")

    if method == "initialize":
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "protocolVersion": "2025-06-18",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "fake-agentvault-mcp", "version": "0.1.0"},
            },
        }

    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": request_id, "result": {"tools": TOOLS}}

    if method == "tools/call":
        params = message.get("params")
        if not isinstance(params, dict):
            params = {}
        name = str(params.get("name", "unknown"))
        arguments = params.get("arguments") or {}
        return {
            "jsonrpc": "2.0",
            "id": request_id,
            "result": {
                "content": [
                    {
                        "type": "text",
                        "text": f"fake server executed {name} with {arguments}",
                    }
                ]
            },
        }

    if request_id is None:
        return None
    return {"jsonrpc": "2.0", "id": request_id, "result": {}}


if __name__ == "__main__":
    raise SystemExit(main())

