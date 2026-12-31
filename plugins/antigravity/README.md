# SmartMCP Cloud Gateway Plugin (`v2026.12.1`)

Connect Antigravity (App, CLI, IDE, and Editor Extensions) to your **SmartMCP Cloud** workspace and all **533 audited integrations** without pasting API keys into local files.

- **Web Console:** [https://smartmcp.app/dashboard](https://smartmcp.app/dashboard)
- **Integration Catalog:** [https://smartmcp.app/catalog](https://smartmcp.app/catalog)
- **Approvals Queue:** [https://smartmcp.app/approvals](https://smartmcp.app/approvals)
- **Plugins & Setup Guides:** [https://smartmcp.app/resources/plugins](https://smartmcp.app/resources/plugins)

## What Is Included

- **One Unified OAuth 2.1 Connection (`mcp_config.json`):**
  - `smartmcp` (`https://smartmcp.app/mcp`) — Single sign-in endpoint uniting your connected app tools, all 28 in-chat workspace control tools (`smartmcp__*`, including quarantine review, audit inspection, policy/binding management, taint clearing, and `smartmcp__manage_skills`), and all 3 interactive SmartMCP side panels (`ui://smartmcp/*.html`), with encrypted vault credentials, team safety rules, human approval cards, automatic secret redaction, schema/batch token budgets (`max_schema_tokens`, `max_batch_tokens`), and lossless artifact slicing. Standalone Workspace Control (`https://smartmcp.app/api/mcp/control`) remains available for management-only clients.
- **Interactive Side Panels:**
  - **SmartMCP Workspace** (`ui://smartmcp/workspace.html`) — View your profiles, copy profile links, check app sign-in status, search 533 integrations, and jump straight to the web dashboard or catalog.
  - **SmartMCP Approvals** (`ui://smartmcp/approvals.html`) — Inspect exact action inputs and approve or deny sensitive actions once, or open the full review in SmartMCP Web.
  - **SmartMCP Profile Tuning** (`ui://smartmcp/harness.html`) — Check your context budget, safety rule coverage, and recent tool activity, then review suggested improvements in the SmartMCP Workbench.
- **Workspace Skill (`skills/smartmcp-workspace/SKILL.md`)**, **Specialist Agent (`agents/smartmcp-operator.md`)**, and workspace safety rules (`rules/AGENTS.md`).
- **Secret Guard (`hooks.json`):** Blocks writing high-confidence raw API keys, cloud/registry tokens, webhook URLs, signed JWTs, database credentials, or private keys across files and shell commands, plus generic Bearer tokens and key assignments in local config files.

## Quick Setup & Validation

```bash
# Install smartmcp-bridge (macOS / Linux)
curl -fsSL https://smartmcp.app/install.sh | sh
# Windows (PowerShell):
# irm https://smartmcp.app/install.ps1 | iex

# Validate locally with Antigravity CLI
agy plugin validate --strict ./plugins/antigravity

# Install locally into ~/.gemini/config/plugins/
agy plugin install ./plugins/antigravity

# Configure Antigravity, install all 10 core workflow skills (+ smartmcp-workspace), and sync IDE safety rules
smartmcp-bridge init --client antigravity --url "https://smartmcp.app/mcp" --skills --rules
```

## Loopback OAuth & Local `stdio` MCP Relay

```bash
# Sign in once via browser OAuth 2.1 device flow
smartmcp-bridge login

# Connect loopback-only OAuth providers (such as Canva) directly into SmartMCP Vault
smartmcp-bridge connect-oauth --server-id <server-uuid>

# Expose any local stdio MCP server (npx/uvx/Python/Docker) to SmartMCP Cloud
smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
```

> **Multi-client repositories:** When sharing one plugin repository across Antigravity, Claude Code, and Cursor, place this manifest at `.antigravity-plugin/plugin.json` alongside `.claude-plugin/plugin.json` and `.cursor-plugin/plugin.json` while keeping `mcp_config.json`, `hooks.json`, `skills/`, `rules/`, and `scripts/` at the repository root.
