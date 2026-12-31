---
name: smartmcp-openapi-to-mcp
description: Use when projecting OpenAPI 3.1 operations into SmartMCP tools, auditing verb annotations, scanning manifests, and pinning egress hosts.
---

# Project OpenAPI 3.1 Operations into Governed MCP Tools

## Test a narrow import

Start with the intended service, approved origin and smallest useful operation set. Read the operation's description, inputs, account requirements and real side effects. A method name alone cannot establish that an action is safe. Reject ambiguous destinations and ask for a corrected specification if the target is unclear.

Preview the generated schema, then check one authorized read against a known record. Confirm that omitted operations stay unavailable. Report import, authentication and first successful call separately. A new or changed write needs its own review.

Start with one operation matching your tag and path filters, then inspect returned `projectedToolsCount`, `quarantinedToolsCount`, pinned schemas, and annotations before making a live call.

## 1. Native MCP First, Then OpenAPI 3.1 Projection

Always check first whether the provider already publishes an official Remote Streamable HTTP MCP server (e.g., Clerk, Coda, Wise, Mailchimp, X, Kit, Apollo, Close, Auth0, Greenhouse, AssemblyAI, Google Slides, SerpApi, plus newly upgraded native OAuth 2.1 remote MCPs `comfyui` at `https://cloud.comfy.org/mcp` and `bfl-flux` at `https://mcp.bfl.ai`) and import native MCP endpoints via `POST /api/v1/servers/import`. When REST projection is needed, target the vendor's current, non-deprecated REST version via `POST https://smartmcp.app/api/v1/openapi/import` (or `/catalog?preset=<slug>` — across SmartMCP's **57** OpenAPI 3.1 REST presets, **27** connectors catalog-wide ship verified live `openApiSpecUrl` specifications including `stripe-rest`, `github-rest`, `jira-cloud-rest`, `slack-web-api`, `twilio-rest`, `resend-rest`, `cloudflare-api`, `outlook-mail`, `microsoft-teams`, `onedrive`, `docuseal`, `figma-rest`, `sendgrid`, `mailgun`, `cohere-api`, `deepgram`, `tailscale`, `alpaca`, and `bfl-flux`):

- **Cycle-safe `#/components/*` `$ref` resolution:** Tracks visited references per branch up to depth `8`, terminating circular schemas cleanly.
- **Selective scope filters:** Scope with `includeTags`, `excludeTags`, `pathPrefixes`, and `maxOperations` (`1..128`, default `64`) to keep LLM context compact. In `meta_surface` and `hybrid` modes, `smartmcp_discover` enforces `max_schema_tokens` (`8,000` default) to auto-compact large projected OpenAPI schemas cleanly and paginate via `nextOffset`.
- **Real HTTP verb dispatch & automatic MCP safety annotations:**

| HTTP Method | `readOnlyHint` | `idempotentHint` | `destructiveHint` |
| :--- | :---: | :---: | :---: |
| `GET`, `HEAD` | `true` | `true` | `false` |
| `PUT` | `false` | `true` | `false` |
| `DELETE` | `false` | `true` | `true` |
| `POST`, `PATCH` | `false` | `false` | `false` |

## 2. Step-by-Step Import & Verification Workflow

1. Resolve target `profileId` from `GET https://smartmcp.app/api/v1/profiles` and choose a distinct slug so the projection coexists cleanly with native MCP servers.
2. Allowlist every required companion host (auth token host, regional EU/AU/JP host, upload host, or data-plane host) and match the vendor's exact auth format (Bearer, `Authorization: OAuth` / `Token`, HTTP Basic, custom/dual headers, or per-request signing).
3. Project the OpenAPI 3.1 document with tag/path scoping and a verified public HTTPS `baseUrlOverride`:

```bash
curl -fsS -X POST -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "profileId": "0195a1b2-0000-7000-8000-000000000001",
    "slug": "stripe_rest",
    "baseUrlOverride": "https://api.stripe.com",
    "includeTags": ["Customers"],
    "excludeTags": ["Internal"],
    "pathPrefixes": ["/v1/"],
    "maxOperations": 32,
    "spec": {
      "openapi": "3.1.0",
      "info": { "title": "Customer lookup", "version": "1.0.0" },
      "paths": { "/v1/customers": { "get": {
        "operationId": "list_customers",
        "tags": ["Customers"],
        "responses": { "200": { "description": "Customer list" } }
      } } }
    }
  }' \
  "https://smartmcp.app/api/v1/openapi/import"
```

4. Seal upstream API credentials via **`POST /api/v1/servers/{serverId}/credentials`** (never `PUT`).
5. Inspect pinned SHA-256 manifests (`-32040` `TOOL_QUARANTINED` on drift), scan imported tool descriptions via `POST /api/v1/skills/scan` or `smartmcp-bridge scan`, dry-run CEL guardrails (including `ctx.session_tainted` for opt-in Runtime Taint Lock) via `POST /api/v1/policies/preview`, and confirm an authentic read against the intended account.

## 3. Red Flags — Never Do This

- Never send `PUT /api/v1/servers/{serverId}/credentials` (`405` — always use `POST`).
- Never project sunset or deprecated REST API versions when an official Remote MCP server or newer API version exists.
- Never omit required regional, token-exchange, upload, or data-plane hosts from `egressDomainAllowlist` (Egress Supervisor fails closed with `-32042`), and never assume static Bearer works for custom-prefix, dual-header, HTTP Basic, or HMAC-signed APIs.
- Never project private, loopback, or metadata URLs (`127.0.0.1`, `169.254.169.254`, `::ffff:7f00:1`, `100.64.0.0/10`) as `servers[0].url` or `baseUrlOverride` (blocked `-32042` `EGRESS_BLOCKED_SSRF`).
- Never assume `GET` tools auto-enable execution caching — execution caching is strictly opt-in.

## 4. Verification Before Completion

Confirm projected tools appear under the profile with verified SHA-256 manifests:
```bash
curl -fsS -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/api/v1/tools?profileId=$SMARTMCP_PROFILE_ID" | jq -e 'any(.tools[]; .trustStatus == "verified" and (.namespacedName | endswith("__list_customers")))'
```
