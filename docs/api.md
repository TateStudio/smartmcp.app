---
title: Interactive OpenAPI 3.1 Reference
description: Look up request parameters, authentication requirements, responses, and error codes in the OpenAPI reference.
section: Developer API
order: 4
---

# Interactive OpenAPI 3.1 Reference

Browse the [interactive API reference](./api.md) to inspect all **158** endpoints and **276** operations with copy-ready examples, or download the live machine-readable spec at `GET /api/openapi.json`.

## Connecting several servers through the API

Import multiple MCP servers at once via `POST /api/v1/servers/import` (using `profileId` and an `mcpServers` map), or project REST APIs via `POST /api/v1/openapi/import` (**27** catalog connectors include verified live OpenAPI specs). Save each upstream's API key against its server ID via `POST /api/v1/servers/{serverId}/credentials`, then verify live account access with one zero-side-effect read via `POST /api/v1/servers/{serverId}/test-read` before combining them in workflows. [Connection walkthrough](./getting-started.md)

## Base URL & Authentication

- **Base URL:** `https://smartmcp.app`
- **REST API (`/api/v1/*`):** `Authorization: Bearer smcp_<tenantHex>_<secret>` or `X-API-Key: smcp_...`
- **MCP Endpoints (`/mcp/{slug}`, `/api/mcp/control`, `/mcp/core`):** [MCP `2026-07-28`](https://modelcontextprotocol.io/specification/2026-07-28) over Streamable HTTP with [OAuth 2.1](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) + PKCE, [RFC 9728 PRM](https://datatracker.ietf.org/doc/rfc9728/) (`/.well-known/oauth-protected-resource/{*path}`), [RFC 8707 Resource Indicators](https://datatracker.ietf.org/doc/rfc8707/), [CIMD `draft-03`](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) (`client_id_metadata_document_supported`), and optional [RFC 9449 DPoP](https://datatracker.ietf.org/doc/rfc9449/) — or `Bearer smcp_...`. Calling bare `/mcp` on a multi-profile workspace without a default profile returns `403` directing you to `/mcp/{slug}` or marking a default profile.
- **Discovery & Plugins:** Universal Plugin Bundle `v2026.12.1` (`/plugins/*`, `/.claude-plugin/marketplace.json`), `/.well-known/agent-card.json`, `/.well-known/skills/index.json`, and `API-Version: 2026-11-01`.
- **SCIM 2.0 Provisioning:** `Authorization: Bearer <scim_token>`

## Key Endpoint Families

- **Unified AI Task Center (`/api/v1/tasks*`):** List and inspect AI tasks unified with execution plans, delegation runs, approvals, handoffs, governed writes, and independent verifications via `GET /api/v1/tasks` and `GET /api/v1/tasks/{taskId}`; cancel (`POST /api/v1/tasks/{taskId}/cancel`) or resume (`POST /api/v1/tasks/{taskId}/resume`) tasks using optimistic CAS (`expectedVersion`) with creator/security-reviewer ownership enforcement and fail-closed taint/approval guards.
- **Cross-Assistant Handoffs (`/api/v1/handoffs*`):** List cursor-paginated offers or create signed single-use handoff offers (`GET`/`POST /api/v1/handoffs`, returning a one-time `offerToken` and `protectedUrl` at `/handoffs/{offerId}` with monotonic taint propagation), and inspect or resolve individual offers via `GET`/`POST /api/v1/handoffs/{offerId}` (`action: "accept" | "decline" | "revoke"` with atomic CAS versioning; token hashes are never exposed).
- **Inline Connection Verification (`/api/v1/servers/{serverId}/test-read`):** Execute one explicitly authorized, verified `readOnlyHint: true`, zero-required-argument tool call to validate live account connectivity and advance the connection's 16-state lifecycle to `ready`.
- **Opt-In Governance Labs (`/api/v1/governance/labs`):** Inspect default-off feature flags (`GET`) or evaluate opt-in fail-closed lab actions (`POST`, returning `403 FEATURE_DISABLED` unless enabled): `autopilot_evaluate` (budget- and approval-gated schedules), `replay_simulate` (strictly read-only workflow simulation with `externalWritesExecuted: 0`), `intelligence_decide` (reviewable recommendations), `marketplace_install_gate` (Skills Firewall + permission preview gate), and `digital_twin_snapshot` (caller-scoped, consent-gated personal context).
- **Connected Agents (`/api/v1/a2a/*`):** Register and manage `a2a`, `openai_compat`, `bridge_acp`, and `bridge_ollama` agents, discover Agent Cards (`/discover`), list BYOK models (`/models`), seal credentials (`/credentials`), and re-pin drifted cards (`/repin`).
- **Workflow Governance, Named Accounts & Verifiable Receipts:** Manage named personal accounts (`/api/v1/accounts`), temporary task-scoped access leases (`/api/v1/temporary-access`), hierarchical execution and spending limits (`/api/v1/budgets`), zero-write policy impact simulation (`POST /api/v1/policies/simulate-impact`), upstream compatibility impact scanning (`/api/v1/compatibility`), collaborative task discussion, decisions, cross-assistant continuation, and execution receipts (`/api/v1/tasks/{taskId}/{comments,decisions,continue,receipt}`), user-controlled memory feedback (`/api/v1/memory/feedback`), regression eval cases (`/api/v1/harness/eval-cases`), workflow reliability scorecards (`GET /api/v1/analytics/scorecards`), shareable versioned profile packages (`/api/v1/profile-packages`), 6 curated AI Team Packs (`/api/v1/team-packs`), and offline Ed25519 receipt verification keys (`GET /.well-known/smartmcp-receipts-jwks.json`).
- **Security, Governance & Self-Service:** Pre-install Skills Firewall (`POST /api/v1/skills/scan`, `0–100` score + SARIF 2.1.0), Agentic Execution Governance (`/api/v1/governance/{lenses,shadow-rules,escrow,receipts,observe,vcr}`), interactive Runtime Taint Lock reset (`/api/v1/profiles/{profileId}/taint/clear`), Agent Muscle Memory (`/api/v1/muscle-memory`), explicit invitations (`/api/v1/invitations/accept`), atomic CEL policy rollback (`/api/v1/policies/revisions/{revisionId}/rollback`), DNS TXT SSO verification (`/api/v1/sso/verify-domain`), and access requests (`/api/v1/access-requests`).
- **Official SDKs (`@smartmcp/sdk`, `smartmcp`):** Zero-dependency TypeScript and Python clients supporting MCP `2026-07-28`, RFC 9449 `Authorization: DPoP <token>` + `DPoP-Nonce` retries, RFC 8414 §3.1 discovery, exact RFC 9207 `iss` checks, SEP-2243 headers, no-redirect HTTP, safe `503` retries, and adapters for OpenAI, Anthropic, Gemini, Vercel AI SDK, Google ADK, LangChain, and CrewAI.
- **Triggers & Outbound Bridge Relays:** Signed inbound webhooks across **93** trigger-ready apps (`/api/v1/triggers`), plus outbound HTTPS/SSE relays for local agents (`/v1/bridge/agents/*`), local `stdio` servers (`/v1/bridge/mcp/*`), and loopback OAuth sealing (`/api/v1/servers/{serverId}/oauth/grant`).

## Structured Error Diagnostics (`X-SmartMCP-Trace-Id` & 24 Categories)

Both the MCP Gateway and Workspace Control emit an end-to-end **`X-SmartMCP-Trace-Id`** response header alongside customer-safe structured error metadata (`codeKey`, `component`, `retryable`, optional `retryAfterMs`, `requestId`, and `suggestedAction`) — never exposing stack traces, database URLs, or internal hostnames:

- **Input, Profile & Auth:** `INVALID_ARGUMENTS`, `MISSING_PROFILE`, `AMBIGUOUS_PROFILE`, `MISSING_AUTHORIZATION`, `EXPIRED_AUTHORIZATION`, `INSUFFICIENT_PERMISSION`, `UNSUPPORTED_PROTOCOL`, `UNSUPPORTED_CAPABILITY`
- **Rate Limits, Timeouts & Availability:** `PROVIDER_RATE_LIMITED`, `SMARTMCP_RATE_LIMITED`, `PROVIDER_TIMEOUT`, `GATEWAY_TIMEOUT`, `PROVIDER_UNAVAILABLE`, `CONTROL_PLANE_UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`, `CIRCUIT_BREAKER_OPEN`
- **Approvals, Outcomes & Limits:** `APPROVAL_REQUIRED`, `APPROVAL_EXPIRED`, `UNKNOWN_MUTATION_OUTCOME`, `INVALID_PROVIDER_RESPONSE`, `PAYLOAD_LIMIT_EXCEEDED`, `PARTIAL_COMPLETION`, `CANCELLED_OPERATION`, `INTERNAL_ERROR`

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
| `-32048` | `429` | `RATE_LIMIT_EXCEEDED` / `BUDGET_LIMIT_EXCEEDED` | Yes | Rate limit or hierarchical execution/spend budget reached; wait for the returned `Retry-After` / `X-RateLimit-Reset` headers or review workspace limits in `/policies`. |
| `-32049` | `503` | `CIRCUIT_BREAKER_OPEN` | Yes | Upstream server temporarily unhealthy; recovers automatically after cool-down. |
| `-32050` | `409`/`423` | `RESOURCE_BUSY` | Yes | Concurrent write contention on the same resource; retry after the returned `Retry-After` interval. |

> **Other standard responses:** Human approval pauses return a normal JSON-RPC response with `resultType: "input_required"`, an approval link, and an A2UI `v1.0` card rather than an error. Expired Desktop/Browser snapshot refs return `STALE_REF` (`suggested_action: "re_snapshot"`). Standard protocol errors include `-32020` (`HeaderMismatch` / invalid header schema), `-32602` (schema validation error with missing/expected field hints), `-32001` (invalid token or expired upstream OAuth grant), `-32021` (missing client capability), `-32022` (unsupported protocol version), and `503` `PLATFORM_KMS_ERROR` (retryable encryption outage).
