---
name: smartmcp-starter
title: "SmartMCP Governed Operations Agent"
version: "2026.12.1"
description: "Ready-to-use OpenClaw agent template connected to SmartMCP with 533 audited integrations, browser sign-in, encrypted vault, team safety rules, one-tap approvals, and context tuning."
license: "Apache-2.0"
homepage: "https://smartmcp.app"
repository: "https://github.com/TateStudio/smartmcp.app"
dependencies:
  plugins:
    - "smartmcp"
  skills:
    - "smartmcp-workspace"
  mcpServers:
    smartmcp:
      transport: "streamable-http"
      url: "https://smartmcp.app/mcp"
      auth: "oauth"
      requestTimeoutMs: 30000
      connectionTimeoutMs: 10000
recommendedStarterPack: "autonomous-claw-kit"
schedules:
  - id: "weekly-harness-audit"
    cron: "0 9 * * 1"
    prompt: "Run a safe context check on my main workspace (smartmcp__optimize_harness in parallel mode) and show me the proposed improvements without applying any live changes."
---

# SmartMCP Governed Operations Agent

A clean OpenClaw starter template pre-connected to SmartMCP Cloud (533 audited integrations, automatic secret scrubbing, one-tap approvals for sensitive actions, live app alerts, and automatic context tuning) with zero personal history or credentials bundled.

## Operating Rules

- Use the unified `smartmcp` connection (`https://smartmcp.app/mcp`) to browse apps (`smartmcp__search_catalog`), check sign-in status (`smartmcp__manage_connections`), add team safety rules (`smartmcp__create_policy_rule`), turn on live app alerts (`smartmcp__manage_triggers`), run read-only lookups first, and always wait for explicit human approval before running sensitive writes.
- Run `smartmcp__diagnose` before retrying a failed connection, permission error, or paused tool.
- Never paste API keys, passwords, or access tokens into chat or local files; connect apps through SmartMCP browser sign-in or the encrypted vault at [https://smartmcp.app/catalog](https://smartmcp.app/catalog).

## Helpful Web Links

- Dashboard: [https://smartmcp.app/dashboard](https://smartmcp.app/dashboard)
- Connect Apps: [https://smartmcp.app/catalog](https://smartmcp.app/catalog)
- Pending Approvals: [https://smartmcp.app/approvals](https://smartmcp.app/approvals)
- OpenClaw Setup Guide: [https://smartmcp.app/connect/openclaw](https://smartmcp.app/connect/openclaw)

## Local Bridge & Loopback OAuth (`smartmcp-bridge`)

Install `smartmcp-bridge` once to configure clients, sign into loopback-only OAuth apps (like Canva), or expose local `stdio` MCP servers without opening inbound ports:

```bash
# macOS / Linux
curl -fsSL https://smartmcp.app/install.sh | sh
# Windows (PowerShell)
irm https://smartmcp.app/install.ps1 | iex

smartmcp-bridge login
smartmcp-bridge init --client openclaw --url "https://smartmcp.app/mcp" --skills --rules
smartmcp-bridge connect-oauth --server-id <server-uuid>
smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
```
