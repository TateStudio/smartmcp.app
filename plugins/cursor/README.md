# SmartMCP for Cursor (`v2026.12.1`)

Connect **Cursor** to **533 audited apps and APIs** over Streamable HTTP with automatic OAuth 2.1 browser sign-in, encrypted vault credentials, team safety rules, one-tap approvals, and zero local API keys.

- **Web Console:** [https://smartmcp.app/dashboard](https://smartmcp.app/dashboard)
- **Cursor Setup Guide:** [https://smartmcp.app/connect/cursor](https://smartmcp.app/connect/cursor)
- **All Plugins:** [https://smartmcp.app/resources/plugins](https://smartmcp.app/resources/plugins)

## Quick Setup with `smartmcp-bridge`

```bash
# 1. Install smartmcp-bridge (macOS / Linux)
curl -fsSL https://smartmcp.app/install.sh | sh
# Windows (PowerShell):
# irm https://smartmcp.app/install.ps1 | iex

# 2. Configure Cursor (.cursor/mcp.json or ~/.cursor/mcp.json), skills, and rules
smartmcp-bridge init --client cursor --url "https://smartmcp.app/mcp" --skills --rules
```

## Loopback OAuth & Local `stdio` MCP Relay

```bash
# Authenticate loopback-only OAuth providers (such as Canva) directly into SmartMCP Vault
smartmcp-bridge login
smartmcp-bridge connect-oauth --server-id <server-uuid>

# Expose any local stdio MCP server (npx/uvx/Python/Docker) through SmartMCP Cloud
smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
```
