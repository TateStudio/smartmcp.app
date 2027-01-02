---
name: smartmcp-quickstart
description: Use when creating a SmartMCP profile, connecting multiple MCP or OpenAPI servers, sealing credentials, and verifying live reads.
---

# SmartMCP Cloud Quickstart: Connect Servers & Verify Your First Read

## Prove the first connection

Choose one profile, one account and one harmless question with a known answer, such as the title of a test issue. Use the profile URL shown by SmartMCP. List the tools available to this assistant. Select the named read when offered and use `smartmcp_discover` only when exposed. If sign-in opens, return to the same profile and repeat the read. A listed server, a completed redirect or `alreadyConnected` alone cannot confirm data access.

Report the account alias, the tool used and whether the expected result arrived. Verify the intended profile and account alias before any write. When discovery or execution meta-tools are exposed, bound calls with `max_schema_tokens`, `max_response_tokens`, and `max_batch_tokens` instead of requesting unbounded payloads. For another assistant, reuse the selected profile URL and check that assistant's sign-in and permissions independently. Never share the first assistant's token.

When onboarding from an integration detail page, record the selected preset slug. After signing in, verify your workspace and profile before sealing credentials. If login lands on Dashboard, open the intended catalog preset link before importing.

To reuse instructions across assistants, check which skills the current profile exposes. Where available use `skills/list` and `skills/get` or the advertised `smartmcp_context` actions `list_skills` and `get_skill`. Read the intended version before using it. Access to instructions grants no additional permission to apps or Memory. If your client lists fewer actions, use only the ones in its current schema.

## 1. Zero-Trust Gateway Surfaces

Connect AI coding clients and enterprise services through **SmartMCP Managed Cloud (`https://smartmcp.app`)** without pasting plaintext API keys into local client configs:

| Surface | URL | Purpose |
| :--- | :--- | :--- |
| **Default Unified MCP** | `https://smartmcp.app/mcp` | Primary profile MCP `2026-07-28` Streamable HTTP gateway (returns an actionable `403` on multi-profile workspaces without an explicit default; pass `/mcp/{slug}` or set `isDefault: true` via `smartmcp__update_profile`) |
| **Profile-Scoped MCP** | `https://smartmcp.app/mcp/{profile_slug}` | Isolated agent profile (reserved slugs: `core`, `tools`, `health`, `status`, `well-known`) |
| **Workspace Control MCP** | `https://smartmcp.app/api/mcp/control` | `28` management tools (profiles, connections, policies, approvals, quarantine, audit, bindings, harness runs, taint clear, and `smartmcp__manage_skills` with `scan`) plus `3` interactive MCP Apps where supported |
| **Core Operator MCP** | `https://smartmcp.app/mcp/core` | `13` operator tools (`owner`/`admin` or `mcp:admin` required) |
| **Developer REST API** | `https://smartmcp.app/api/v1/*` | Scoped REST API + OpenAPI `2026.12.14` (`158` paths / `276` operations at `https://smartmcp.app/api/openapi.json`) |

## 2. Multi-Server Profile Workflow

1. **Create or select an isolated profile & exposure mode:** Sign in at `https://smartmcp.app/login`, inspect workspaces (`GET /api/v1/workspaces`), and create a profile with a distinct slug (e.g., `creative`) via `POST /api/v1/profiles`. Choose **Mode A (`defaultExposureMode: "native_progressive"`, default)** for direct named-tool JSON Schema 2020-12 constrained decoding, SEP-2243 zero-parse routing, and high prompt-cache stability on focused profiles, or opt into **Mode B (`"meta_surface"` or `"hybrid"`)** for large multi-app workspaces that benefit from on-demand `smartmcp_discover` / `smartmcp_execute` / `smartmcp_batch` token budgets. Tune exposure mode, opt-in ChronoGraph Vault (`builtinMemoryEnabled`, `defaultMemoryVisibility: "private_profile"` recommended for autonomous agent profiles), or opt-in Active Immune toggles (`taintLockEnabled`, `aiJuryEnabled`, `muscleMemoryEnabled`) via `PATCH /api/v1/profiles/{profileId}`.
2. **Import servers, Starter Packs, Role Kits, or AI Team Packs (up to 32 per manifest):** Start from one of **7 Quick-start Role Kits** (*Software developer*, *Business owner*, *Marketing team*, *Research assistant*, *Customer support*, *Personal productivity*, *AI automation agency*) or deploy one of **6 curated Business & Personal AI Team Packs** (`GET`/`POST`/`DELETE /api/v1/team-packs`: *Software Development Team*, *E-Commerce Operations Team*, *Marketing Team*, *Personal Productivity Assistant*, *Customer Support Team*, *Business Operations Team* — installing paused read-only starter workflows and least-privilege daily budgets with zero automatic write grants). Alternatively, import remote MCP servers (`POST /api/v1/servers/import`), project OpenAPI 3.1 REST APIs (`POST /api/v1/openapi/import`, persisted as `remote_http`; **27** catalog connectors ship verified live `openApiSpecUrl` specifications), or pick from **533 audited catalog entries** (**103** live-verified, graded **`L1`–`L5`** from `L1 — Listed` to `L5 — Certified` with independent live operational health — **462** native MCPs including remote OAuth 2.1 MCPs for `comfyui` at `https://cloud.comfy.org/mcp` and `bfl-flux` at `https://mcp.bfl.ai`, **57** OpenAPI 3.1 REST presets, **13** isolated hosted sandboxes, and **1** Unified SaaS Bridge at `https://api.unified.to/mcp`; **93** trigger-ready; **2,080** unique sample tools) across **10 Starter Packs** (`GET https://smartmcp.app/integrations.json`). Use unique lowercase server slugs and strip all plaintext secrets from imported headers and env maps.
   - **Zero-credential smoke test (`62` zero-auth presets, including `37` instant remote `public_zero_auth` MCPs):** Start with `context7` (`context7__resolve-library-id`, `context7__query-docs`), `deepwiki` (`deepwiki__ask_wiki_question`), `microsoft-learn`, `aws-knowledge` (`aws_knowledge__search_documentation`), `uno-platform`, `livekit-docs`, `authzed`, `chainguard-docs`, `directus-docs`, `timescale-docs`, or any live-verified zero-auth connector (`claude-docs`, `openai-docs`, `discord-docs`, `temporal-docs`, `solana-docs`, `stability-docs`, `autodesk-product-help`, `adobe-status`, `redpanda-docs`, and read-only `polymarket`).
   - **Pre-install security hygiene:** Scan any untrusted third-party skill bundle locally with `smartmcp-bridge scan <path>` (or in chat via `smartmcp__manage_skills` with `action: "scan"`) before installing it.
   - **Share existing connectors across agent profiles:** Instead of duplicating credentials for every agent profile, mount an already-connected server onto additional profiles via `POST /api/v1/mounts` (or `/profiles`) with optional `readOnlyOverride: true`, `aliasSlug`, and `allowedToolPatterns` glob allowlists.
3. **Match the upstream authentication model & Named Connected Accounts** (check `clientEligibilityNote` and `egressDomains` first):
   - **Zero-auth public:** Callable immediately once discovery pins `manifest_sha256`.
   - **Per-user OAuth 2.1 (DCR/CIMD) & Named Connected Accounts (`/api/v1/accounts`):** Start consent via `POST /api/v1/servers/{serverId}/oauth/connect` (automatic single-flight refresh keeps refreshable grants active even after short-lived access tokens age out; `DELETE .../oauth/disconnect` to revoke). Link multiple labeled personal accounts per app (`work`, `personal`, `billing`) via `/api/v1/accounts`, set an optional profile default, or target a specific account per call with `_meta["io.smartmcp/accountAlias"]` / `_meta["io.smartmcp/grantId"]` — SmartMCP enforces **zero silent fallback** (`ACCOUNT_SELECTION_REQUIRED` / `PINNED_ACCOUNT_UNAVAILABLE`) and checks active dependencies before revocation.
   - **Enterprise Pre-Registered / Admin-Enabled & Loopback OAuth:** Verify that each provider's OAuth authorization server domain is listed in `egressDomains`. Complete vendor app/admin setup first when pre-registered OAuth is required (e.g., Asana MCP app, Salesforce External Client App, Google Workspace, DocuSign, Wrike, Front, MongoDB Atlas Org AI toggle, AWS IAM `AWSMCPSignInOAuthAccessPolicy`), or run `smartmcp-bridge connect-oauth` for loopback-only OAuth providers.
   - **Sealed Shared Credential (API key / Bearer / `client_credentials`):** Seal via **`POST /api/v1/servers/{serverId}/credentials`** (never `PUT`), then run `POST /api/v1/tools` with `{"action":"sync"}`.
4. **Verify authentic live discovery & run an inline test read:** Inspect each server's **16-state connection lifecycle** (`not_configured`, `configured`, `auth_required`, `expired`, `authorized`, `tools_discovered`, `test_read_verified`, `ready`, `no_tools_available`, `incomplete_discovery`, `limited_permissions`, `incompatible`, `degraded`, `stale_snapshot`, `error`, `disabled`) and `discoveryStatus` (`observed`, `empty_authorized`, `incomplete_snapshot`, `auth_required`, `protocol_unsupported`, `failed`, or `rediscovery_required`), or run `smartmcp__diagnose` on `/api/mcp/control` (which distinguishes empty workspaces `no_profile_found` from multi-profile workspaces without a default `profile_selection_required` listing `availableProfiles` and guided `nextSteps`; `smartmcp__connect_server` enforces fail-closed HTTPS + anti-SSRF returning `ssrf_blocked`). Run one zero-side-effect read-only check via `POST /api/v1/servers/{serverId}/test-read` (or a harmless read from the target account) to promote `tools_discovered` to `ready` before combining workflows, and capture `X-SmartMCP-Trace-Id` + structured `codeKey` diagnostics if any step fails.

## 3. Connect Your AI Client

```bash
# Auto-configure detected clients (36 supported clients, 33 file-based targets) + install skills
smartmcp-bridge init --url "https://smartmcp.app/mcp/creative" --skills --rules
smartmcp-bridge doctor

# Or connect Claude Code directly
claude mcp add --transport http smartmcp "https://smartmcp.app/mcp/creative"
```

- **Client setup snippets & validation hints:** Call `smartmcp__get_client_setup` on `/api/mcp/control` to generate client configs resolved from the target profile's live `defaultExposureMode` and stored client bindings (`exposureModeSource`: `binding` | `explicit` | `profile_default` | `generic_default`; validates `profileSlug` `/^[a-z0-9-]{2,64}$/` and returns `profile_not_found` for unknown slugs). Both Data Plane and Workspace Control `-32602` validation errors embed concise bounded required/expected fields in the top-level error `message` alongside `requiredFields`, `expectedProperties`, and `remediationHint`.
- **Loopback-only OAuth & local `stdio` servers:** Run `smartmcp-bridge connect-oauth --server-id <server-uuid>` to authorize loopback-only OAuth apps directly into the SmartMCP Vault, and `smartmcp-bridge proxy --server-id <server-uuid> -- <command>` to relay local `stdio` or loopback MCP servers without opening inbound ports.

Stateless MCP `2026-07-28` clients can call `server/discover` to receive negotiated extensions (`io.modelcontextprotocol/tasks`, `io.modelcontextprotocol/skills`, `io.modelcontextprotocol/files` with `maxInlineBytes: 262144`, `io.modelcontextprotocol/events`, `io.modelcontextprotocol/ui`, and dual-key A2UI `io.a2ui/surfaces` + `org.a2ui/ui`) plus live `harnessCensus`.

## 4. Red Flags — Never Do This

- Never send `PUT /api/v1/servers/{serverId}/credentials` (`405` — use `POST` to seal, `DELETE ?credentialId=<uuid>` to remove).
- Never send `PUT /api/v1/profiles/{profileId}` (`405` — always use `PATCH`).
- Never paste raw upstream vendor secrets into local `mcp.json` or agent system prompts, or bypass SmartMCP by wiring upstream servers directly in client configs.
- Never name a profile `core`, `tools`, `health`, `status`, or `well-known`.

## 5. Verification Before Completion

Set `SMARTMCP_PROFILE_SLUG` to your selected profile, confirm tool discovery returns non-empty tools, and run one verified read per provider matching the intended account:

```bash
curl -fsS -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/mcp/${SMARTMCP_PROFILE_SLUG}/tools" | jq -e '.tools | length > 0'
```
