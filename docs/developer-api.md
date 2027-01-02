---
title: Developer API and webhooks
description: Use a scoped key or OAuth token to call the REST API, integrate official SDKs, execute tools, and verify signed webhooks.
section: Developer API
order: 3
---

# Developer API and webhooks

Use the REST API (**`158` OpenAPI paths / `276` unique HTTP operations**) or official SDKs to manage workspaces, mint hosted OAuth links, call profile tools over plain HTTP, verify Ed25519 receipts, and receive signed webhooks. [Interactive OpenAPI reference](https://smartmcp.app/api/openapi.json)

## Authentication & Scopes

Authenticate requests to `https://smartmcp.app/api/v1/*` with either:

- **Scoped API Key:** `Authorization: Bearer smcp_<tenantHex>_<secret>` or `X-API-Key: smcp_<tenantHex>_<secret>`
- **[OAuth 2.1 (`draft-ietf-oauth-v2-1`)](https://datatracker.ietf.org/doc/draft-ietf-oauth-v2-1/) Token:** Bearer or [RFC 9449 `DPoP`](https://datatracker.ietf.org/doc/rfc9449/) JWT discovered via [RFC 9728 Protected Resource Metadata](https://datatracker.ietf.org/doc/rfc9728/) (`/.well-known/oauth-protected-resource/{*path}`) and `/.well-known/oauth-authorization-server` — enforcing exact profile URL [RFC 8707 Resource Indicators](https://datatracker.ietf.org/doc/rfc8707/), [CIMD `draft-03`](https://datatracker.ietf.org/doc/draft-ietf-oauth-client-id-metadata-document/) (`client_id_metadata_document_supported: true`), and RFC 9207 `iss` parameters (enabling ChatGPT's stable callback `https://chatgpt.com/connector_platform_oauth_redirect` and CIMD `client_id` `https://chatgpt.com/oauth/client.json`)

Every API key carries explicit least-privilege scopes (non-admins cannot mint `api:admin` or `mcp:admin`, and profile-bound keys stay confined to their `profileId`):

| Scope | Effective Role | What it allows |
| :--- | :--- | :--- |
| `api:read` | `viewer` | Read profiles, tools, policies, analytics, audit logs, and memory |
| `api:write` | `developer` | Create/edit profiles, import servers/OpenAPI, seal credentials (`POST`), write memory |
| `api:admin` | `admin` | Manage members, API keys, SSO/SCIM, compliance, webhooks, vaults, and workspace hardening |
| `mcp:admin` | `admin` | Use `/mcp/core` (`13` admin `smartmcp__*` tools) |
| `mcp:tools:read` | Data Plane | List tools over MCP or `/mcp/{profile_slug}/tools` |
| `mcp:tools:call` | Data Plane | Execute tools over JSON-RPC `tools/call` or `POST /mcp/{profile_slug}/tools/{name}/call` |

```typescript
const res = await fetch("https://smartmcp.app/api/v1/profiles", {
  headers: {
    Authorization: `Bearer ${process.env.SMARTMCP_API_KEY}`,
    "Content-Type": "application/json",
  },
});
const { profiles } = await res.json();
```

### Official SDKs (`@smartmcp/sdk` TypeScript & `smartmcp` Python)

Connect custom apps and agent frameworks with **zero third-party runtime dependencies** — supporting MCP `2026-07-28`, RFC 9449 `Authorization: DPoP <token>` + automatic `DPoP-Nonce` retries, RFC 8414 §3.1 discovery, exact RFC 9207 `iss` callback validation, SEP-2243 `Mcp-Name` headers, fail-closed no-redirect HTTP, safe idempotent-only `503` retries, typed governance errors, Hosted Connect Links, HMAC webhook verification, and drop-in adapters for OpenAI, Anthropic, Gemini, Vercel AI SDK, Google ADK, LangChain, and CrewAI:

```bash
npm install @smartmcp/sdk
pip install smartmcp
```

```typescript
import { SmartMcpClient } from "@smartmcp/sdk";
import { toVercelAiTools } from "@smartmcp/sdk/vercel";

const client = new SmartMcpClient({
  baseUrl: "https://smartmcp.app",
  apiKey: process.env.SMARTMCP_API_KEY!,
  profileSlug: "engineering",
  maxRetries: 2, // automatically honors 429 Retry-After
});

await client.initialize();
const vercelTools = await toVercelAiTools(client);
const result = await client.callTool("linear__list_issues", { limit: 10 });

// Mint a hosted Connect Link from your backend & poll until user finishes OAuth
const { connectLink } = await client.createConnectLink({
  profileId: process.env.SMARTMCP_PROFILE_ID!,
  serverId: process.env.SMARTMCP_SERVER_ID!,
});
const completed = await client.waitForConnectLink(connectLink.id);
await client.close();
```

```python
import os
from smartmcp import SmartMcpClient
from smartmcp.adapters.openai import to_openai_tools

with SmartMcpClient(
    base_url="https://smartmcp.app",
    api_key=os.environ["SMARTMCP_API_KEY"],
    profile_slug="engineering",
    max_retries=2,
) as client:
    client.initialize()
    tools = to_openai_tools(client)
    result = client.execute_tool("linear__list_issues", {"limit": 10})
    link = client.create_connect_link(
        profile_id=os.environ["SMARTMCP_PROFILE_ID"],
        server_id=os.environ["SMARTMCP_SERVER_ID"],
    )
    print("Open to authorize:", link["connectUrl"])
```

### Other Compatible SDKs & Optional Headers

SmartMCP also works cleanly with the official **MCP Ruby SDK** (`MCP::Client::HTTP`), **Antigravity Python SDK** (`google.antigravity`, Streamable HTTP), **Grok SDK** (`@grok/sdk`), `@qwen-code/sdk`, and `@modelcontextprotocol/client`. Programmatic callers can attach optional governance headers:

- `X-SmartMCP-Surface`: `local` | `cloud` | `shared_channel` | `api` (ignored if the binding sets `pinnedSurface`).
- `X-SmartMCP-Acting-User`: identifies the teammate steering a shared-channel session (read-only attribution for CEL rules and approval cards; never elevates access).
- `X-SmartMCP-Validation-Mode: tool_result`: returns schema validation errors as inline `isError: true` tool results with field hints so agents self-correct in one turn.
- `X-SmartMCP-Delegation`: signed provenance header carried automatically across delegated agent hops.

## Connecting an account from another app (Hosted Connect Links)

Let end-users connect their own GitHub, Linear, or Gmail accounts without your app ever touching raw OAuth tokens:

1. **Keep your key on the server:** Call `POST /api/v1/connect-links` (`client.createConnectLink({ profileId, serverId })`) from your backend using a scoped `api:write` key. Never ship `SMARTMCP_API_KEY` to browser code.
2. **Send `connectUrl` to the user:** They sign in on `/connect-link/{token}`, and SmartMCP seals the grant directly inside SmartMCP Managed Envelope KMS.
3. **Handle polling states (`client.waitForConnectLink(id)`):**
   - `pending` — User has not finished browser sign-in yet.
   - `completed` — Grant is sealed; verify with one permitted read before starting writes.
   - `expired` — Single-use link expired; mint a fresh link.
   - `failed` — User cancelled or upstream rejected sign-in; surface a clear retry option.
   - If a local poll times out while still `pending`, check `GET /api/v1/connect-links/{linkId}` before creating a new link.

## Plain REST Tool Discovery & Execution

Call profile tools over plain HTTP from any backend worker without an MCP client:

```bash
# List available tools and their input schemas
curl -fsS 'https://smartmcp.app/mcp/engineering/tools?format=mcp' \
  -H "Authorization: Bearer $SMARTMCP_API_KEY"
```

Execute a tool via `POST /mcp/{profile_slug}/tools/{name}/call` with a JSON `arguments` object using a key carrying `mcp:tools:call` (or `api:write`/`api:admin`/`mcp:admin` — read-only keys carrying only `mcp:tools:read` or `api:read` return `403`). Check both the HTTP status and tool result before starting the next step, and reconcile uncertain writes before retrying. [Gateway error reference](./api.md)

## Response Headers & Rate Limits

Every API and gateway response includes helpful headers:

- `X-Request-Id` — Control Plane correlation ID (UUIDv7)
- `X-SmartMCP-Trace-Id` — End-to-end diagnostic trace ID (`req_<32-hex>`) emitted across **both JSON and SSE streaming responses** on MCP Gateway and Workspace Control endpoints, paired with [OpenTelemetry GenAI & MCP Semantic Conventions](https://github.com/open-telemetry/semantic-conventions-genai) telemetry (currently emitting `mcp.method.name`, `rpc.system.name = "jsonrpc"`, and `error.type = "tool_error"` on tool errors while tracking 2027 SemConv alignment) for audit and support correlation
- `API-Version` — `2026-11-01` (Control Plane)
- `X-RateLimit-Limit`, `X-RateLimit-Remaining`, `X-RateLimit-Reset`, and `Retry-After` on every `429` response
- Strict security headers (`Content-Security-Policy: default-src 'none'; frame-ancestors 'none'` on JSON routes, `Cache-Control: no-store` on health, export, and secret-minting responses, and `X-Content-Type-Options: nosniff` on CSV exports)

### 24-Category Customer-Safe Error Contract

Gateway and Workspace Control errors attach structured, customer-safe diagnostics inside `error.data` (`codeKey`, `component`, `retryable`, optional `retryAfterMs`, `requestId`, and `suggestedAction`) matching `X-SmartMCP-Trace-Id` without leaking stack traces or internal URLs:

| Group | `codeKey` Values |
| :--- | :--- |
| **Request, Profile & Auth** | `INVALID_ARGUMENTS`, `MISSING_PROFILE`, `AMBIGUOUS_PROFILE`, `MISSING_AUTHORIZATION`, `EXPIRED_AUTHORIZATION`, `INSUFFICIENT_PERMISSION`, `UNSUPPORTED_PROTOCOL`, `UNSUPPORTED_CAPABILITY` |
| **Quotas, Timeouts & Health** | `PROVIDER_RATE_LIMITED`, `SMARTMCP_RATE_LIMITED`, `PROVIDER_TIMEOUT`, `GATEWAY_TIMEOUT`, `PROVIDER_UNAVAILABLE`, `CONTROL_PLANE_UNAVAILABLE`, `DEPENDENCY_UNAVAILABLE`, `CIRCUIT_BREAKER_OPEN` |
| **Approvals, Payloads & Execution** | `APPROVAL_REQUIRED`, `APPROVAL_EXPIRED`, `UNKNOWN_MUTATION_OUTCOME`, `INVALID_PROVIDER_RESPONSE`, `PAYLOAD_LIMIT_EXCEEDED`, `PARTIAL_COMPLETION`, `CANCELLED_OPERATION`, `INTERNAL_ERROR` |

## RFC 9457 Problem Details & Error Anchors

Control Plane errors return standard **RFC 9457 `application/problem+json`** payloads (`type`, `title`, `status`, `code`, `detail`, `requestId`) alongside `error: code`:

```json
{
  "type": "https://smartmcp.app/docs/developer-api#errors-insufficient_scope",
  "title": "Forbidden",
  "status": 403,
  "code": "insufficient_scope",
  "detail": "API key requires 'api:write' scope for this endpoint.",
  "requestId": "0194f1a2-7b1e-7c01-9a22-4f8c1d0e9b11"
}
```

### unauthorized [#errors-unauthorized]
HTTP `401`. Missing, malformed, expired, or revoked `smcp_...` API key, OAuth 2.1 JWT, or session cookie.

### insufficient_scope [#errors-insufficient_scope]
HTTP `403`. Valid credential, but missing the required `api:*` / `mcp:admin` scope, workspace role, or `profileId` binding.

### validation_failed [#errors-validation_failed]
HTTP `400`. Request payload or query parameters failed schema validation; inspect the `issues` array.

### not_found [#errors-not_found]
HTTP `404`. Target resource UUID or profile slug does not exist inside your workspace scope.

### rate_limit_exceeded [#errors-rate_limit_exceeded]
HTTP `429`. Rate limit reached; wait for the returned `Retry-After` and `X-RateLimit-Reset` headers before retrying.

### kms_unavailable [#errors-kms_unavailable]
HTTP `503`. Envelope KMS failed closed rather than storing or signing secrets without encryption; retry with backoff.

## Signed Webhook Verification

SmartMCP signs webhook and SIEM deliveries (`mrtr_approval_required`, `mrtr.approved`, `mrtr.denied`, `tool_quarantined`, `policy_denied`, `injection_detected`, `kms_rotated`, `kms_deleted`, `trigger_fired`, or `*`) with per-destination secrets using `X-SmartMCP-Signature-256` (`v1=<hex>`), `X-SmartMCP-Timestamp`, and `X-SmartMCP-Nonce`:

```typescript
import { createHmac, timingSafeEqual } from "node:crypto";

export function verifySmartMcpWebhook(
  rawBody: string,
  timestamp: string,
  nonce: string,
  signatureHeader: string,
  signingSecret: string,
): boolean {
  const expected =
    "v1=" +
    createHmac("sha256", signingSecret)
      .update(`${timestamp}.${nonce}.${rawBody}`, "utf8")
      .digest("hex");
  const a = Buffer.from(expected, "utf8");
  const b = Buffer.from(signatureHeader, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}
```

## Workspace Control MCP & Specialized APIs

- **Workspace Control MCP (`POST /api/mcp/control`):** Exposes **28** `smartmcp__*` tools plus **3** interactive MCP Apps (`workspace`, `approvals`, `harness`) for managing profiles, connectors, rules, skills, approvals, harnesses, and billing from chat (rejects browser cookies fail-closed; accepts OAuth 2.1 + DPoP or scoped `smcp_...` keys). `/mcp/core` separately provides **13** admin tools.
- **Security & Governance APIs:**
  - `POST /api/v1/servers/{serverId}/test-read` — Run one verified, zero-side-effect read-only tool call to validate live account connectivity and update the 16-state connection lifecycle.
  - `POST /api/v1/skills/scan` — Run the SmartMCP Skills Firewall (`0–100` score, OWASP findings, or SARIF 2.1.0).
  - `POST /api/v1/profiles/{profileId}/taint/clear` — Clear active Runtime Taint Lock (interactive admin/security-reviewer session + `{ "confirm": true }`).
  - `POST /api/v1/policies/simulate-impact` — Run zero-write policy impact simulation (`externalWritesExecuted: 0`) against authorized `historical_metadata`, `saved_eval_cases`, `manual_examples`, or `representative_scenarios` before deploying rule changes.
  - `/api/v1/accounts` — List, label, switch defaults, and revoke named personal connected accounts with masked provider identities and dependency counts (rejects service API keys with `403 SERVICE_PRINCIPAL_CANNOT_USE_PERSONAL_GRANT`).
  - `/api/v1/budgets` — Configure and enforce hierarchical `workspace → profile → workflow/agent → task` call, write, token, duration, and spend limits with atomic reserve/settle/reconcile accounting.
  - `/api/v1/temporary-access` — Create, approve, inspect, and revoke time-bounded temporary task-scoped tool access leases (`_meta["io.smartmcp/temporaryLeaseId"]`).
  - `/api/v1/profile-packages` — Export, preview permission diffs, share via expiring tokens, and import zero-secret versioned profile packages.
  - `/api/v1/team-packs` — Inspect live connector readiness, dry-run install, deploy, or cleanly uninstall the **6 curated Business & Personal AI Team Packs**.
  - `/api/v1/compatibility` — Scan upstream tool/schema changes against profile workflows, rules, lenses, and mounts, then test or approve safe mappings.
  - `/api/v1/memory/feedback` — Submit user-controlled ChronoGraph Vault verdicts (`helpful`, `incorrect`, `outdated`, `irrelevant`) and corrective actions (`supersede_with_correction`, `make_private`, `mark_outdated`) that update live recall ranking, and read usefulness metrics.
  - `/api/v1/harness/eval-cases` — Capture sanitized failure-to-eval regression/capability test cases and run offline baseline-vs-candidate replays.
  - `GET /api/v1/analytics/scorecards` — Retrieve auditable workflow reliability & performance scorecards with Wilson 95% confidence intervals and `pass^k` stability metrics.
  - `GET /.well-known/smartmcp-receipts-jwks.json` — Public read-only RFC 7517 Ed25519 JWKS endpoint (`Cache-Control: public, max-age=300`) for 100% offline verification of SmartMCP governance and execution receipts.
  - `/api/v1/governance/{lenses,shadow-rules,escrow,receipts,observe,vcr}` — Manage Tool Lenses (with `X-SmartMCP-Require-CAS` optimistic versioning), Shadow Rules, Write Escrow & Diff-Carts, Signed Receipts, Shadow X-Ray, and Replay Cassettes.
  - `/api/v1/governance/labs` — Default-off (`false`), fail-closed (`403 FEATURE_DISABLED`) opt-in lab foundations for Autopilot (`/autopilot`), read-only Replay (`/replay`), Intelligence (`/intelligence`), Marketplace install gating (`/marketplace`), and caller-scoped Digital Twin context.
  - `/api/v1/muscle-memory`, `/api/v1/access-requests`, `/api/v1/invitations/accept`, `/api/v1/sso/verify-domain`, `/api/v1/policies/revisions/{revisionId}/rollback`, and `POST /api/v1/compliance` (SmartMCP Managed Envelope KMS key rotation and owner-only key erasure).
- **Tasks, Collaborative Workspace, Handoffs, Connected Agents & Bridge Relays:** Manage unified AI tasks on `/api/v1/tasks` (`GET` list/detail, `POST /api/v1/tasks/{taskId}/{cancel,resume}` with CAS `expectedVersion`), collaborate and audit via `/api/v1/tasks/{taskId}/comments` (sanitized discussion), `/api/v1/tasks/{taskId}/decisions` (CAS-versioned decisions & blockers), `POST /api/v1/tasks/{taskId}/continue` (secret-free cross-assistant continuation briefs & single-use `#token=...` fragment URLs with `Referrer-Policy: no-referrer`), and `GET /api/v1/tasks/{taskId}/receipt` (redacted Execution Receipts separating approved vs. independently verified external outcomes and Ed25519 integrity), single-use cross-assistant handoffs on `/api/v1/handoffs` and `/api/v1/handoffs/{offerId}` (`GET` direct lookup + `POST` CAS `accept`/`decline`/`revoke` + `/handoffs/{offerId}` `protectedUrl`), connected agents on `/api/v1/a2a/*`, coordination APIs on `/api/v1/{mounts,plans,verifications,write-operations}`, outbound bridge relays on `/v1/bridge/{agents,mcp}/*`, and loopback OAuth grant sealing on `POST /api/v1/servers/{serverId}/oauth/grant`.
- **Triggers, Analytics & Billing:** Configure inbound webhooks on `/api/v1/triggers`, inspect Net-ROI & latency on `GET /api/v1/analytics/net-roi`, manage client bindings on `/api/v1/bindings`, tune harnesses on `/api/v1/harness`, and handle Polar.sh / Dodo Payments / PayMongo subscriptions on `/api/v1/billing/*` (`pro`, `team`, `business`).

See our [Pricing](https://smartmcp.app/pricing), [Terms of Service](https://smartmcp.app/terms), and [Privacy Policy](https://smartmcp.app/privacy) for commercial and data-handling commitments.
