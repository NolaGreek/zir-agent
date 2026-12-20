# Connecting `zir-agent` to Desktop MCP Clients (`adapters/zir_mcp_proxy.py`)

`zir-agent mcp-stdio` implements a strict, stateless/session-bounded MCP `2026-07-28` JSON-RPC 2.0 policy gate (rejecting notifications without `id` with `-32600`). Desktop hosts such as **Claude Desktop**, **Cursor**, and **Claude Code** frequently speak the legacy `2025-11-25` handshake (`initialize` -> silent `notifications/initialized` -> `ping`) or disconnect early on `stdin` EOF.

[`adapters/zir_mcp_proxy.py`](../adapters/zir_mcp_proxy.py) is a single-file, zero-dependency Python 3 stdlib outer adapter (MIT-licensed) that bridges both protocol eras while keeping `zir-agent`'s frozen `1.x` Rust core and host-owned 3-lock `SessionState` completely untouched.

## Security Boundaries Enforced by the Outer Adapter

1. **Dual-era framing without weakening the core:** Handles `server/discover` (`2026-07-28`), `initialize` (`2025-11-25`), silent `notifications/*` (zero `stdout` output), and `ping` in the outer layer; forwards `tools/list` and `tools/call` to a persistent `zir-agent mcp-stdio` child process.
2. **Host-owned 3-lock `SessionState` stays in Rust:** Pass `--max-session-public-bytes`, `--max-session-public-calls`, and repeatable `--deny-if-session-untrusted` to the adapter; they are forwarded to the persistent `zir-agent mcp-stdio` child and never serialized to Python or JSON-RPC.
3. **Upstream `tools/list` rug-pull pinning (`--tools-baseline`):** When proxying an upstream stdio MCP server (`--upstream-cmd`), the adapter verifies upstream `tools/list` via `zir-agent check-drift --tools-baseline ... --tools-candidate ... --format json` and fails closed (`E_DRIFT_TOOL_CHANGED`) if any tool field (`description`, `title`, `inputSchema`, `outputSchema`, `annotations`) drifted.
4. **Error-leakage hygiene + JSONL audit log (`--audit-log`):** Appends structured JSONL decisions to a host-owned file while stripping local filesystem paths from error strings returned to untrusted clients, and exits `0` cleanly on early `stdin` EOF.

---

## Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "zir-agent": {
      "command": "python3",
      "args": [
        "/abs/path/to/zir-agent/adapters/zir_mcp_proxy.py",
        "--zir-bin", "/abs/path/to/zir-agent",
        "--manifest", "/abs/path/to/policy/host.toml",
        "--scan-public-egress-secrets",
        "--max-session-public-calls", "5",
        "--max-session-public-bytes", "4096",
        "--deny-if-session-untrusted", "cap.tool.send_email",
        "--audit-log", "/abs/path/to/logs/zir_audit.jsonl"
      ]
    }
  }
}
```

## Cursor (`.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "zir-agent": {
      "command": "python3",
      "args": [
        "/abs/path/to/zir-agent/adapters/zir_mcp_proxy.py",
        "--zir-bin", "/abs/path/to/zir-agent",
        "--manifest", "/abs/path/to/policy/host.toml",
        "--scan-public-egress-secrets",
        "--max-session-public-calls", "5",
        "--audit-log", "/abs/path/to/logs/zir_audit.jsonl"
      ]
    }
  }
}
```

## Claude Code (`claude mcp add`)

```bash
claude mcp add zir-agent -- python3 /abs/path/to/zir-agent/adapters/zir_mcp_proxy.py   --zir-bin /abs/path/to/zir-agent   --manifest /abs/path/to/policy/host.toml   --scan-public-egress-secrets   --max-session-public-calls 5   --audit-log /abs/path/to/logs/zir_audit.jsonl
```

## Pinning an Upstream MCP Server Against Silent Rug-Pulls

```bash
python3 adapters/zir_mcp_proxy.py   --zir-bin ./target/release/zir-agent   --manifest examples/host.toml   --tools-baseline examples/mcp_tools_baseline.json   --upstream-cmd "node /abs/path/to/upstream_mcp_server.js"   --audit-log /tmp/zir_upstream_audit.jsonl
```

If the upstream server mutates any tool `description`, `title`, `inputSchema`, `outputSchema`, or `annotations`, `zir-agent check-drift` rejects `tools/list` with `E_DRIFT_TOOL_CHANGED` and blocks all subsequent upstream `tools/call` forwarding.
