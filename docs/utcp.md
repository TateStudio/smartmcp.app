---
title: UTCP 1.0 Read-Only Discovery Manual
description: Fetch a read-only UTCP 1.0 discovery manual to inspect and call a profile's REST tools from clients that do not speak MCP.
section: Protocol
order: 7
---

# UTCP 1.0 Read-Only Discovery Manual

A **[UTCP `1.0` manual](https://github.com/universal-tool-calling-protocol/utcp-specification)** lists the tools available on a SmartMCP profile along with the plain HTTP endpoints and input schemas needed to call them—ideal for clients and runtimes that do not speak [MCP `2026-07-28`](https://modelcontextprotocol.io/specification/2026-07-28) directly.

## Endpoints & Authentication

Fetch the manual using either your profile's slug or its immutable UUID:

- `GET https://smartmcp.app/mcp/{profile_slug}/utcp`
- `GET https://smartmcp.app/v1/p/{profile_id}/utcp`

Authenticate with `Authorization: Bearer smcp_<tenantHex>_<secret>`, `X-API-Key`, or an OAuth 2.1 Bearer / DPoP JWT carrying `mcp:tools:read` or `api:read`.

```bash
curl -fsS "https://smartmcp.app/mcp/engineering/utcp" \
  -H "Authorization: Bearer $SMARTMCP_API_KEY"
```

## Narrowing & Governance Parity

Inspect `tools[].name`, `inputs`, and `tool_call_template` (`url`, `http_method`, `content_type`, and `auth`) across any connected server on the profile—whether from SmartMCP's **533 audited catalog connectors** (**103** live-verified, graded `L1`–`L5`) or a custom MCP/OpenAPI endpoint.

- **Clean narrowing & lifecycle accuracy:** Append `?servers=releases,design` to limit the manual to specific connected servers. Only verified, discovered capabilities are exposed (quarantined tools are omitted automatically), and you can confirm live account connectivity with `POST /api/v1/servers/{serverId}/test-read` before sharing a manual with downstream runtimes.
- **Read-only discovery & structured diagnostics:** Fetching the manual never executes any tool. Each call requires an authorized execution request (`POST /mcp/{profile_slug}/tools/{name}/call`) evaluated against your profile's schemas, `pinnedSurface`, CEL rules, human approval gates, and independent action verification — returning `X-SmartMCP-Trace-Id` plus customer-safe 24-category error metadata (`codeKey`, `component`, `retryable`, `suggestedAction`) on any failure. [Discovery and calls over REST](./developer-api.md)
