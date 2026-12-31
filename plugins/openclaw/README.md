# SmartMCP Plugin & Agent Template for OpenClaw (`2026.12+`)

Connect OpenClaw (`v2026.12+`) to **533 ready-made apps and APIs** (plus 2,625+ additional cloud app actions) with one unified OAuth 2.1 login, no scattered API keys, built-in secret scrubbing, one-tap human approvals on sensitive writes, compact token-saving responses, real-time app alerts, and profile tuning.

- **Web Console:** [https://smartmcp.app/dashboard](https://smartmcp.app/dashboard)
- **OpenClaw Setup Guide:** [https://smartmcp.app/connect/openclaw](https://smartmcp.app/connect/openclaw)
- **All Plugins:** [https://smartmcp.app/resources/plugins](https://smartmcp.app/resources/plugins)

## Quick Setup (Official OpenClaw CLI & `~/.openclaw/openclaw.json`)

```bash
# 1. Register the single unified Streamable HTTP MCP endpoint via official OpenClaw CLI
# (unites connected app tools, all 28 smartmcp__* workspace controls, and MCP Apps;
# standalone https://smartmcp.app/api/mcp/control remains available if needed)
openclaw mcp add smartmcp --url "https://smartmcp.app/mcp" --transport streamable-http --auth oauth

# 2. Complete OAuth 2.1 login and verify tool discovery
openclaw mcp login smartmcp
openclaw mcp doctor smartmcp --probe

# 3. Or install this local plugin bundle directory
openclaw plugins install ./plugins/openclaw
openclaw gateway restart
```

### Equivalent `~/.openclaw/openclaw.json` Entry

```json
{
  "mcp": {
    "servers": {
      "smartmcp": {
        "url": "https://smartmcp.app/mcp",
        "transport": "streamable-http",
        "auth": "oauth"
      }
    }
  }
}
```

## Included Agent Template (`2026.12+`)

Import `./templates/smartmcp-starter` via **Customize > Templates** or:

```bash
openclaw templates add ./plugins/openclaw/templates/smartmcp-starter
```

This template bundles instructions, skills, and a weekly non-mutating `smartmcp__optimize_harness` proposal schedule with zero personal history or secrets included.

## 1-Command `smartmcp-bridge` Install, Loopback OAuth & Local `stdio` Proxy

```bash
# Install smartmcp-bridge (macOS / Linux)
curl -fsSL https://smartmcp.app/install.sh | sh
# Windows (PowerShell):
# irm https://smartmcp.app/install.ps1 | iex

# Auto-configure OpenClaw (~/.openclaw/openclaw.json), Agent Skills, and safety rules
smartmcp-bridge init --client openclaw --url "https://smartmcp.app/mcp" --skills --rules

# Sign in via browser OAuth 2.1 device flow
smartmcp-bridge login

# Connect loopback-only OAuth providers (such as Canva) into SmartMCP Vault
smartmcp-bridge connect-oauth --server-id <server-uuid>

# Expose any local stdio MCP server (npx/uvx/Python/Docker) to SmartMCP Cloud
smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
```
