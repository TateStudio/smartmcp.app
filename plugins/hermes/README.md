# SmartMCP for Hermes Agent (`v2026.12.1`)

Connect **Hermes Agent** to **533 cloud apps and APIs** through one secure profile URL—with one-click browser sign-in (`smartmcp__manage_connections`), automatic secret protection, team safety rules, human approvals on sensitive actions, real-time app alerts, and context tuning.

- **Web Console:** [https://smartmcp.app/dashboard](https://smartmcp.app/dashboard)
- **Hermes Setup Guide:** [https://smartmcp.app/connect/hermes](https://smartmcp.app/connect/hermes)
- **All Plugins:** [https://smartmcp.app/resources/plugins](https://smartmcp.app/resources/plugins)

## Native Python Plugin (`plugin.yaml` + `__init__.py`)

This bundle ships the native Hermes Agent Python plugin (`plugin.yaml` + `__init__.py`) that adds SmartMCP skills, pre-call secret protection, safety checks before each model call, and `/smartmcp-*` slash commands alongside the `~/.hermes/config.yaml` unified MCP server configuration (Streamable HTTP default; supports `lazy: true` deferred schema cache). For the universal **Agent Plugins 1.0** bundle, see `packages/smartmcp-plugin` (`/plugins/agent-plugin`).

```bash
hermes plugins install ./plugins/hermes --enable
```

## Setup (Official `~/.hermes/config.yaml` + CLI)

1. Register the single unified Streamable HTTP endpoint via the official Hermes CLI (or merge `./config.yaml` into `~/.hermes/config.yaml` — it unites your connected app tools, all 28 `smartmcp__*` workspace controls, and MCP Apps on one OAuth 2.1 login; standalone `https://smartmcp.app/api/mcp/control` stays available if needed):

```bash
hermes mcp add smartmcp --url "https://smartmcp.app/mcp" --auth oauth
hermes mcp login smartmcp
hermes mcp test smartmcp
```

### Equivalent `~/.hermes/config.yaml` Block

```yaml
mcp_servers:
  smartmcp:
    url: "https://smartmcp.app/mcp"
    auth: oauth
    timeout: 300
    # Optional deferred schema cache: lazy: true
```

2. Install the `agentskills.io`-compliant SmartMCP skills into `~/.hermes/skills/`:

```bash
npx skills add https://smartmcp.app --skill smartmcp-quickstart
npx skills add https://smartmcp.app --skill smartmcp-cel-governance
```

## 1-Command `smartmcp-bridge` Install, Loopback OAuth & Local `stdio` Proxy

```bash
# Install smartmcp-bridge (macOS / Linux)
curl -fsSL https://smartmcp.app/install.sh | sh
# Windows (PowerShell):
# irm https://smartmcp.app/install.ps1 | iex

# Auto-configure Hermes Agent, Agent Skills, and workspace safety rules
smartmcp-bridge init --client hermes --url "https://smartmcp.app/mcp" --skills --rules

# Sign in via browser OAuth 2.1 device flow
smartmcp-bridge login

# Connect loopback-only OAuth providers (such as Canva) into SmartMCP Vault
smartmcp-bridge connect-oauth --server-id <server-uuid>

# Expose any local stdio MCP server (npx/uvx/Python/Docker) to SmartMCP Cloud
smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
```
