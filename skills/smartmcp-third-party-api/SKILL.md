---
name: smartmcp-third-party-api
description: Use when calling the SmartMCP REST API, exporting provider tool schemas, scanning skills, verifying HMAC webhooks, or reading RFC 9457.
---

# Call the SmartMCP Developer REST API

## Check the outcome before retrying

Match the exact path and method in [the SmartMCP API reference](https://smartmcp.app/api/openapi.json). Confirm the workspace, profile and minimum required scope. Use a bounded read first. If more results are needed, follow the documented cursor. Treat a limited response as partial.

On a rate limit, honor `Retry-After`. If a write times out, inspect the resource or existing task before sending it again. Do not invent an idempotency parameter. Record only safe status details and a request reference. Never include tokens, signing secrets or signed links in the report.

Verify every incoming webhook against the exact raw request bytes before parsing JSON, and validate timestamp freshness plus nonce replay protection. On an ambiguous write timeout, reconcile the target resource or audit entry before retrying. Inspect `Content-Type` to distinguish an RFC 9457 problem document from a gateway JSON-RPC error. [RFC 9457](https://www.rfc-editor.org/rfc/rfc9457.html)

## 1. Authentication & Least-Privilege Scopes

Authenticate with `Authorization: Bearer smcp_<tenantHex>_<secret>`, `X-API-Key: smcp_<tenantHex>_<secret>`, or an OAuth 2.1 Bearer JWT (with optional RFC 9449 `DPoP` proof binding). Profile-scoped keys are strictly confined to their `profileId`; non-admins cannot mint `api:admin` or `mcp:admin`:

| Scope | Permitted Operations |
| :--- | :--- |
| `api:read` | `GET`/`HEAD` inspection routes, `POST /api/v1/skills/scan`, and REST tool schema listing |
| `mcp:tools:read` | Discovery and schema inspection only (`tools/list`, `smartmcp_discover`, `GET /mcp/{profile_slug}/tools`); invoking tools via `tools/call` requires `mcp:tools:call` (returns HTTP `403` otherwise) |
| `mcp:tools:call` | Least-privilege tool execution across JSON-RPC `tools/call` and `POST /mcp/{profile_slug}/tools/{name}/call` |
| `api:write` | Profile `PATCH`, servers, policies, OpenAPI import, credential sealing `POST`, taint clear, Muscle Memory management, and REST tool calls |
| `api:admin` | API keys, members, SSO/SCIM, webhooks, BYOV vaults, billing, and workspace hardening |
| `mcp:admin` | `/mcp/core` workspace administration MCP (`13` tools) |

## 2. Standard Headers, RFC 9457 & Canonical Error Codes

Responses include `X-Request-Id` (UUIDv7), `X-SmartMCP-Trace-Id` (end-to-end gateway and Workspace Control correlation ID emitted consistently across **both JSON and SSE** responses, including `401`, `403`, and `503` errors), `API-Version: 2026-11-01`, and `X-RateLimit-{Limit,Remaining,Reset}` (plus `Retry-After` on `429`).
- **RFC 9457 (`application/problem+json`):** carries `type` (`https://smartmcp.app/docs/developer-api#errors-<code>`), `title`, `status`, `code`, `detail`, and `requestId`.
- **24-category customer-safe error contract:** Gateway and Workspace Control errors attach `codeKey`, `component`, `retryable`, optional `retryAfterMs`, `requestId`, and `suggestedAction` (covering `INVALID_ARGUMENTS`, `MISSING_PROFILE`, `AMBIGUOUS_PROFILE`, `MISSING_AUTHORIZATION`, `EXPIRED_AUTHORIZATION`, `INSUFFICIENT_PERMISSION`, `UNSUPPORTED_PROTOCOL`, `UNSUPPORTED_CAPABILITY`, `PROVIDER_RATE_LIMITED`, `SMARTMCP_RATE_LIMITED`, `PROVIDER_TIMEOUT`, `GATEWAY_TIMEOUT`, `PROVIDER_UNAVAILABLE`, `CONTROL_PLANE_UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`, `CIRCUIT_BREAKER_OPEN`, `APPROVAL_REQUIRED`, `APPROVAL_EXPIRED`, `UNKNOWN_MUTATION_OUTCOME`, `INVALID_PROVIDER_RESPONSE`, `PAYLOAD_LIMIT_EXCEEDED`, `PARTIAL_COMPLETION`, `CANCELLED_OPERATION`, and `INTERNAL_ERROR`) without leaking stack traces or internal URLs.
- **Gateway JSON-RPC error codes:** `-32020` `INVALID_HEADER_SCHEMA`, `-32021` `REQUIRED_CAPABILITIES`, `-32040` `TOOL_QUARANTINED` (`409`), `-32041` `POLICY_DENIED_CEL` (`403`), `-32042` `EGRESS_BLOCKED_SSRF` (`403`), `-32043` `SANDBOX_QUOTA_EXCEEDED` (`429`), `-32044` `SANDBOX_STATE_RESET` (`503`), `-32045` `MEMORY_CLEARANCE_DENIED` (`403`), `-32046` `MEMORY_DISABLED` (`403`), `-32047` `PROMPT_INJECTION_BLOCKED` (`403`), `-32048` `RATE_LIMIT_EXCEEDED` / `BUDGET_LIMIT_EXCEEDED` (`429`), `-32049` `CIRCUIT_BREAKER_OPEN` (`503`), `-32050` `RESOURCE_BUSY` (`409`).

## 3. REST Tool Adapter (No MCP Client Needed)

Export tool schemas formatted for OpenAI, Anthropic, Gemini, or MCP (`defer_tools` is a boolean `true` or `false`):
```bash
curl -fsS -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/mcp/default/tools?format=openai&defer_tools=true"
```

List tools for the caller's profile first, substitute the exact discovered tool name and profile slug, pass only authorized fields between steps, and reconcile uncertain writes on the destination:
```bash
curl -fsS -X POST -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{"arguments":{"owner":"acme","repo":"app"}}' \
  "https://smartmcp.app/mcp/default/tools/github__get_repository/call"
```

## 4. OpenAPI `2026.12.14` Surface & `v1=` HMAC Webhooks

- **Canonical OpenAPI 3.1.0 spec:** `https://smartmcp.app/api/openapi.json` (**158** paths / **276** operations; includes `x-smartmcp-error-codes`).
- **Core Control Plane routes:**
  - Credentials, Named Accounts, verification, catalog & profiles: `POST /api/v1/servers/{serverId}/credentials`, `POST /api/v1/servers/{serverId}/test-read` (zero-side-effect read-only connectivity check advancing the 16-state lifecycle), `/api/v1/accounts` (Named Connected Accounts with explicit alias/default binding, zero silent fallback, and revoke dependency checks), `/api/v1/profile-packages` (shareable versioned credential-free profile snapshots), `/api/v1/team-packs` (6 curated Business & Personal AI Team Packs), `POST /api/v1/openapi/import` (**27** catalog connectors publish verified live `openApiSpecUrl` specs; browse all **533** audited integrations — **103** live-verified, graded `L1`–`L5` with independent health — via `GET https://smartmcp.app/integrations.json`), and `PATCH /api/v1/profiles/{profileId}` (including opt-in `taintLockEnabled`, `aiJuryEnabled`, `aiJuryAgentSlugs`, `muscleMemoryEnabled`)
  - Unified AI Task Center, Receipts & Cross-Assistant Handoffs: `GET /api/v1/tasks`, `GET /api/v1/tasks/{taskId}`, `POST /api/v1/tasks/{taskId}/{cancel,resume}` (optimistic CAS `expectedVersion`, fail-closed on tainted tasks and pending approvals), `/api/v1/tasks/{taskId}/{comments,decisions,continue,receipt}` (collaborative comments/decisions, cross-assistant continuation, and signed Ed25519 Execution Receipts verifiable offline via `GET /.well-known/smartmcp-receipts-jwks.json`), plus `GET`/`POST /api/v1/handoffs` (cursor-paginated; emits `/handoffs/{offerId}` `protectedUrl`) and `GET`/`POST /api/v1/handoffs/{offerId}` (`accept` | `decline` | `revoke` with atomic CAS; never leaks token hashes)
  - Policy Simulation, Leases, Budgets, Compatibility & Governance Labs: `POST /api/v1/policies/simulate-impact` (zero-write historical policy impact simulation), `/api/v1/temporary-access` (expiring call-limited task-scoped tool leases), `/api/v1/budgets` (hierarchical workspace/profile/workflow/principal daily limits), `/api/v1/compatibility` (breaking vs non-breaking upstream schema/permission drift monitoring), `POST /api/v1/skills/scan` (JSON or SARIF 2.1.0), `POST /api/v1/profiles/{profileId}/taint/clear`, `GET`/`PATCH`/`DELETE /api/v1/muscle-memory`, `GET /api/v1/approvals/mrtr` (returns `taintContext` and advisory `juryReport`), and `GET`/`POST /api/v1/governance/labs` (all 5 flags disabled by default, returning `403 FEATURE_DISABLED` unless enabled: Autopilot, read-only Replay, Intelligence, Marketplace gate, and caller-scoped Digital Twin)
  - Adaptive Harness, Eval Cases, Scorecards & Memory Feedback: `GET`/`POST /api/v1/harness` (`manual` | `auto_propose` | `safe_auto_tune`, 1-click rollback, `30/min` per-profile limit), `/api/v1/harness/eval-cases` (failure-to-eval regression cases), `/api/v1/analytics/scorecards` (Wilson 95% CI & `pass^k` workflow reliability scorecards), and `/api/v1/memory/feedback` (user-controlled memory feedback and correction)
  - Workspace Skills & Hosted Connect Links: `GET`/`POST`/`DELETE /api/v1/skills` (scoped workspace and profile skill bundles) and `POST /api/v1/connect-links` (hosted end-user OAuth/Vault connection links)
  - Official SDKs: TypeScript/JavaScript (`@smartmcp/sdk`) and Python (`smartmcp`)
  - Managed Billing (`api:admin`): `/api/v1/billing/*` supporting hosted global checkout, billing portal management, plan reconciliation, and HMAC-verified webhooks
- **Webhook verification:** Compute HMAC-SHA256 over `${timestamp}.${nonce}.${rawBody}` and compare in constant time against **`X-SmartMCP-Signature-256`** (`v1=<hex>`), validating **`X-SmartMCP-Timestamp`** and caching **`X-SmartMCP-Nonce`**.

## 5. Red Flags — Never Do This

- Never check `X-API-Version` (real header is `API-Version`) or `instance` (real RFC 9457 field is `requestId`).
- Never expect `sha256=<hex>` on webhooks — SmartMCP emits **`v1=<hex>`** in `X-SmartMCP-Signature-256`.
- Never pass a glob string to `defer_tools` — `defer_tools` accepts boolean `true` or `false` only (combine with `?tools=...` for globs).
- Never send `PUT /api/v1/servers/{serverId}/credentials` or `PUT /api/v1/profiles/{profileId}` (use `POST` and `PATCH`).

## 6. Verification Before Completion

Confirm authenticated REST access, `API-Version`, and `defer_tools=true`:
```bash
curl -fsSI -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/api/v1/profiles" | grep -i "api-version: 2026-11-01"
curl -fsS -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/mcp/default/tools?format=openai&defer_tools=true" | jq -e '.tools | type == "array"'
```
