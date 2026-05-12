# MCP Wrapper Mode

AgentVault can run as a stdio proxy in front of an MCP server.

```text
MCP Client -> AgentVault MCP Proxy -> MCP Server
```

The proxy forwards normal JSON-RPC messages, but intercepts `tools/call` requests. Each tool call is evaluated against an MCP policy before the real server sees it.

## Run

```bash
agentvault mcp wrap -- python3 examples/fake_mcp_server.py
```

Use a custom MCP policy:

```bash
agentvault --policy policies/mcp-default.json mcp wrap -- python3 examples/fake_mcp_server.py
```

## Policy

```json
{
  "name": "mcp-default",
  "global": {
    "default_effect": "deny"
  },
  "mcp_tools": {
    "filesystem.read_file": {
      "effect": "allow",
      "risk": "medium",
      "path_arguments": ["path"],
      "allowed_paths": ["."],
      "denied_argument_patterns": ["*.env", "*/.env", "*id_rsa*", "*credentials*", "*secrets*"]
    },
    "*delete*": {
      "effect": "deny",
      "risk": "critical",
      "reason": "destructive MCP tools are disabled by the default policy"
    }
  }
}
```

## Blocked Tool Call

Input:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"filesystem.read_file","arguments":{"path":".env"}}}
```

Output:

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "error": {
    "code": -32001,
    "message": "AgentVault blocked MCP tool call"
  }
}
```

## Why This Matters

MCP lets agents discover and call tools. AgentVault adds runtime enforcement:

- Unknown tools are denied by default.
- Tool names can be matched exactly or with wildcards.
- Argument values can be blocked with patterns.
- Path arguments can be restricted to allowed directories.
- Every allowed or blocked tool call is written to the audit log.

