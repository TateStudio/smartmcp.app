---
name: smartmcp-unified-bridge
description: Use when importing the Unified SaaS Bridge preset, scoping connector categories, binding regional hosts, and gating SaaS writes.
---

# Connect & Govern a Unified SaaS Bridge Profile

## Confirm the destination before routing

Select the requested service, region and account. Check that this profile exposes the needed category and operation. A catalog entry or remote connection can exist while the downstream account still needs sign-in. Use the returned connection instructions without requesting secrets in chat.

Read a known test item through the selected account. If the result is absent, verify category, region, account and consent before broadening a search. Never silently switch regions or enable unrelated categories. Return the verified destination and the next missing step.

After import, list the actual namespaced tools for your selected profile and category, bind saved CEL policies to those exact names, and preview one permitted read and one approval-gated write with synthetic arguments. Retain the catalog slug, profile ID, discovered tool name, and policy decision as handoff evidence.

## 1. Architecture & Category Scope Discipline

The Unified SaaS Bridge (`unified-to-saas-bridge`, setup guide: `https://smartmcp.app/integrations/unified-to-saas-bridge`) exposes **39 SaaS categories** (CRM, HRIS, ATS, Accounting, Commerce, Marketing, Messaging, Ticketing, Storage, Calendar, Payments, GenAI, FHIR Healthcare, and more) through SmartMCP's governed gateway.

Keep every session tightly scoped to only the categories needed for the job using category filters, `meta_surface` discovery (`smartmcp_discover`), or per-request URL narrowing (`?servers=unified-to-saas-bridge&tools=...`).

## 2. Step-by-Step Safe Connection Workflow

1. **Import canonical preset:** Import via `/catalog?preset=unified-to-saas-bridge` or `POST /api/v1/servers/import`.
2. **Bind credentials to the exact regional MCP host:** Seal Unified API credentials via **`POST /api/v1/servers/{serverId}/credentials`** (never `PUT`) against the exact regional endpoint host:
   - US: `https://api.unified.to/mcp`
   - EU: `https://api-eu.unified.to/mcp`
   - AU: `https://api-au.unified.to/mcp`
   *(Legacy `mcp-api*.unified.to/mcp` aliases remain active. Unified exposes Streamable HTTP supporting `Authorization: Bearer`, `x-api-key`, or OAuth 2.1 DCR/CIMD + PKCE; `?token=` query auth is deprecated. Credentials are AAD-bound per host and cannot be reused across regions.)*
3. **Verify live tool names & govern writes:** Query `GET /api/v1/tools?profileId=<uuid>` to record the exact server slug, canonical tool names, and argument schemas (catalog sample names can differ from live imported names). Apply `require_mrtr_approval` to write patterns, preview with synthetic arguments via `POST /api/v1/policies/preview`, confirm unrelated categories stay hidden in filtered discovery, and reconcile any uncertain write timeout against the destination before retrying.
4. **Protect PII & prevent exfiltration:** Append `?hide_sensitive=true` whenever querying employee, candidate, or healthcare records so emails, SSNs, phones, and tokens are masked recursively before entering LLM context. Enable opt-in **Runtime Taint Lock** (`taintLockEnabled: true`) on profiles combining external reads with SaaS write connectors so `ctx.session_tainted` automatically escalates outbound mutations to human MRTR review.

## 3. Red Flags — Never Do This

- Never guess a stale SaaS bridge slug or call non-existent `/api/v1/integrations` — always use canonical slug **`unified-to-saas-bridge`** verified via `GET https://smartmcp.app/integrations.json`.
- Never send `PUT /api/v1/servers/{serverId}/credentials` (`405` — always use `POST`).
- Never write `tool.matches(...)`, `tool.name`, or `req.method` in CEL — always use **`ctx.tool_name`** and `args.*`.

## 4. Verification Before Completion

Confirm the connector dossier and catalog record resolve HTTP `200`, then dry-run your CEL policy via `POST /api/v1/policies/preview` (`{ profileId, clientBindingId, tool, args }`):
```bash
curl -fsS "https://smartmcp.app/integrations/unified-to-saas-bridge.md" | head -n 5
curl -fsS "https://smartmcp.app/integrations.json" | jq -e 'any(.integrations[]; .slug == "unified-to-saas-bridge")'
```
