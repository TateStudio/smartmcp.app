---
title: Interactive OpenAPI 3.1 Reference
description: Look up request parameters, authentication requirements, responses, and error codes in the OpenAPI reference.
section: Developer API
order: 4
---

# Interactive OpenAPI 3.1 Reference

Browse the [interactive API reference](./api.md) to inspect all **123** endpoints and **214** operations with copy-ready examples, or download the live machine-readable spec at `GET /api/openapi.json`.

## Connecting several servers through the API

Import multiple MCP servers at once via `POST /api/v1/servers/import` (using `profileId` and an `mcpServers` map), or project REST APIs via `POST /api/v1/openapi/import` (**27** catalog connectors include verified live OpenAPI specs). Save each upstream's API key against its server ID via `POST /api/v1/servers/{serverId}/credentials`, then test one authorized read per server before combining them in workflows. [Connection walkthrough](./getting-started.md)

## Base URL & Authentication

- **Base URL:** `https://smartmcp.app`
- **REST API (`/api/v1/*`):** `Authorization: Bearer smcp_<tenantHex>_<secret>` or `X-API-Key: smcp_...`
- **MCP Endpoints (`/mcp/{slug}`, `/api/mcp/control`, `/mcp/core`):** OAuth 2.1 + PKCE + optional RFC 9449 DPoP (`/.well-known/oauth-protected-resource/{*path}`) or `Bearer smcp_...`. Calling bare `/mcp` on a multi-profile workspace without a default profile returns `403` directing you to `/mcp/{slug}` or marking a default profile.
- **Discovery & Plugins:** Universal Plugin Bundle `v2026.12.1` (`/plugins/*`, `/.claude-plugin/marketplace.json`), `/.well-known/agent-card.json`, `/.well-known/skills/index.json`, and `API-Version: 2026-11-01`.
- **SCIM 2.0 Provisioning:** `Authorization: Bearer <scim_token>`

## Key Endpoint Families

- **Connected Agents (`/api/v1/a2a/*`):** Register and manage `a2a`, `openai_compat`, `bridge_acp`, and `bridge_ollama` agents, discover Agent Cards (`/discover`), list BYOK models (`/models`), seal credentials (`/credentials`), and re-pin drifted cards (`/repin`).
- **Security, Governance & Self-Service:** Pre-install Skills Firewall (`POST /api/v1/skills/scan`, `0–100` score + SARIF 2.1.0), Agentic Execution Governance (`/api/v1/governance/{lenses,shadow-rules,escrow,receipts,observe,vcr}`), interactive Runtime Taint Lock reset (`/api/v1/profiles/{profileId}/taint/clear`), Agent Muscle Memory (`/api/v1/muscle-memory`), explicit invitations (`/api/v1/invitations/accept`), atomic CEL policy rollback (`/api/v1/policies/revisions/{revisionId}/rollback`), DNS TXT SSO verification (`/api/v1/sso/verify-domain`), and access requests (`/api/v1/access-requests`).
- **Official SDKs (`@smartmcp/sdk`, `smartmcp`):** Zero-dependency TypeScript and Python clients supporting MCP `2026-07-28`, RFC 9449 `Authorization: DPoP <token>` + `DPoP-Nonce` retries, RFC 8414 §3.1 discovery, exact RFC 9207 `iss` checks, SEP-2243 headers, no-redirect HTTP, safe `503` retries, and adapters for OpenAI, Anthropic, Gemini, Vercel AI SDK, Google ADK, LangChain, and CrewAI.
- **Triggers & Outbound Bridge Relays:** Signed inbound webhooks across **93** trigger-ready apps (`/api/v1/triggers`), plus outbound HTTPS/SSE relays for local agents (`/v1/bridge/agents/*`), local `stdio` servers (`/v1/bridge/mcp/*`), and loopback OAuth sealing (`/api/v1/servers/{serverId}/oauth/grant`).

## Gateway Error Codes (`-32040` .. `-32050`)

Every gateway error includes a clear code key and whether it is safe to retry:

| Code | HTTP | Constant | Retryable | How to resolve |
| :-: | :-: | :--- | :---: | :--- |
| `-32040` | `409` | `TOOL_QUARANTINED` | No | Tool schema or Agent Card fingerprint changed; review and re-pin or block in `/approvals` or `/api/v1/a2a/{agentId}/repin`. |
| `-32041` | `403` | `POLICY_DENIED_CEL` | No | Blocked by RBAC, CEL rule, or delegation depth/cycle guard; adjust arguments or request access. |
| `-32042` | `403` | `EGRESS_BLOCKED_SSRF` | No | Target URL resolved to a private/loopback/metadata IP or disallowed redirect. |
| `-32043` | `429` | `SANDBOX_QUOTA_EXCEEDED` | Yes | Hosted sandbox concurrency or vCPU budget reached; retry after backoff. |
| `-32044` | `503` | `SANDBOX_STATE_RESET` | Yes | Ephemeral sandbox restarted; re-initialize and verify any write before repeating. |
| `-32045` | `403` | `MEMORY_CLEARANCE_DENIED` | No | Caller lacks sensitivity clearance for the requested memory tier. |
| `-32046` | `403` | `MEMORY_DISABLED` | No | Profile has memory disabled or HIPAA Zero-Payload Retention enabled. |
| `-32047` | `403` | `PROMPT_INJECTION_BLOCKED` | No | Firewall blocked prompt-injection instructions or invisible Unicode smuggling. |
| `-32048` | `429` | `RATE_LIMIT_EXCEEDED` | Yes | Rate limit hit; wait for the returned `Retry-After` and `X-RateLimit-Reset` headers. |
| `-32049` | `503` | `CIRCUIT_BREAKER_OPEN` | Yes | Upstream server temporarily unhealthy; recovers automatically after cool-down. |
| `-32050` | `409`/`423` | `RESOURCE_BUSY` | Yes | Concurrent write contention on the same resource; retry after the returned `Retry-After` interval. |

> **Other standard responses:** Human approval pauses return a normal JSON-RPC response with `resultType: "input_required"`, an approval link, and an A2UI `v1.0` card rather than an error. Expired Desktop/Browser snapshot refs return `STALE_REF` (`suggested_action: "re_snapshot"`). Standard protocol errors include `-32020` (`HeaderMismatch` / invalid header schema), `-32602` (schema validation error with missing/expected field hints), `-32001` (invalid token or expired upstream OAuth grant), `-32021` (missing client capability), `-32022` (unsupported protocol version), and `503` `PLATFORM_KMS_ERROR` (retryable encryption outage).
