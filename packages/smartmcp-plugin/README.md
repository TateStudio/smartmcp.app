# SmartMCP Cloud Gateway — Universal Multi-Harness Plugin (`v2026.12.1`)

One clean plugin package for **533 audited integrations** across Claude Code, OpenAI Codex, Antigravity, Cursor, GitHub Copilot CLI, Gemini CLI, Qwen Code, OpenClaw, Hermes Agent, Devin, xAI Grok, Kimi Code, Qoder, OpenCode, Kilo Code, Pi Agent, Windsurf, Cline, and AWS Kiro.

- **Unified OAuth 2.1 Endpoint (`smartmcp`):** `https://smartmcp.app/mcp` — Single sign-in endpoint uniting your connected app tools, all 28 in-chat `smartmcp__*` control tools, and all 3 interactive MCP App panels (`ui://smartmcp/*.html`). Standalone Workspace Control (`https://smartmcp.app/api/mcp/control`) remains available for management-only clients.
- **Plugins & Setup Guides:** [https://smartmcp.app/resources/plugins](https://smartmcp.app/resources/plugins)
- **Integration Catalog:** [https://smartmcp.app/integrations](https://smartmcp.app/integrations)

> **Antigravity Package Note:** `packages/smartmcp-plugin` is the cross-harness source monorepo bundle covering all 16 harnesses. For direct Antigravity loading and strict validation, use the dedicated Antigravity-loadable package at `plugins/antigravity` (verified with `0` errors and `0` warnings via `agy plugin validate --strict plugins/antigravity`).

## Context & Batch Budget Safety

- **`smartmcp_discover`:** Enforces `max_schema_tokens` (default `8,000`, auto-compacting large OpenAPI schemas and paginating cleanly via `nextOffset`).
- **`smartmcp_batch`:** Enforces `max_batch_tokens` (`512`–`16,000`, default `12,000`) with smallest-first inline packing, a 4-tier structural compaction ladder, and lossless batch-level artifact offload (never raw-slicing envelopes).
- **Secret Guard:** Pre-write hook blocks high-confidence raw API keys, cloud credentials, npm/PyPI/GitHub/Sentry tokens, and private keys across all local files, plus generic Bearer tokens and key assignments in local config files.

## 1-Command `smartmcp-bridge` Install & Setup

```bash
# macOS / Linux
curl -fsSL https://smartmcp.app/install.sh | sh

# Windows (PowerShell)
irm https://smartmcp.app/install.ps1 | iex

# Sign in via browser OAuth 2.1 device flow
smartmcp-bridge login

# Auto-configure your AI client(s), install all 10 core workflow skills (+ smartmcp-workspace), and sync safety rules
smartmcp-bridge init --client <client> --url "https://smartmcp.app/mcp" --skills --rules
```

## Loopback-Only OAuth & Local `stdio` MCP Servers

- **Loopback-only OAuth providers (e.g. Canva):**
  ```bash
  smartmcp-bridge connect-oauth --server-id <server-uuid>
  ```
- **Any local `stdio` MCP server (`npx`, `uvx`, Python, Node, or Docker):**
  ```bash
  smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
  ```
