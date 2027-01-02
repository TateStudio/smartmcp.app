---
title: Workspace Administration, RBAC & Billing
description: Manage team roles, approvals, credential boundaries, member revocation, inbound triggers, billing plans, and troubleshooting.
section: Administration
order: 12
---

# Workspace Administration, RBAC & Billing

SmartMCP separates workspace administration, security review, development, and read-only access with clear roles and an immutable audit log in [Activity](https://smartmcp.app/audit).

## Where Everything Lives in the Workspace

| Section | Route | What you do there |
| :--- | :--- | :--- |
| **Home** | `/dashboard` | Plain-English status overview, quick profile URL copy, and live topology |
| **Connections** | `/catalog` | Browse 533 connectors, authorize OAuth apps, save Vault credentials, and configure triggers |
| **Profiles** | `/profiles` | Create `/mcp/{slug}` endpoints, pick exposure modes, manage clients, Named Connected Accounts, Shareable Profile Packages, AI Team Packs, Compatibility Monitoring, Connected Agents, and scan skills |
| **Test a tool** | `/workbench` | Dry-run CEL rules, test schema hints, preview A2UI cards, and tune Adaptive Harness settings |
| **Approvals** | `/approvals` | Approve or deny paused writes, clear Runtime Taint Lock, and review quarantined tools |
| **AI Tasks** | `/tasks` | Track active, approval-paused, completed, and failed tasks, collaborate with comments & decisions, continue work across assistants, cancel/resume with CAS, and inspect independent verifications & signed Execution Receipts |
| **Handoffs** | `/handoffs/[offerId]` | Review and accept, decline, or revoke single-use cross-assistant handoff offers |
| **Rules** | `/policies` | Author CEL rules and **Visual Field-Level Permissions**, run **Zero-Write Policy Impact Simulation**, install **Starter safety rules**, roll back revisions, manage **Temporary Access Leases** & **Hierarchical Budgets**, and configure Execution Governance |
| **Memory** | `/memory` | Opt-in ChronoGraph Vault notes, Standing Briefs, Directives, Lenses, Spatial Canvas, **User-Controlled Memory Feedback & Correction**, and GDPR erasure |
| **Usage** | `/analytics` | Track signed Net-ROI token savings, **Workflow Reliability Scorecards** (Wilson CIs & `pass^k`), latency percentiles, cache hit rates, budgets/quotas, and billing |
| **Activity** | `/audit` | Inspect invocation logs, admin audit history, SIEM status, and export CSV/JSON |
| **Team** | `/team` | Invite members, assign roles, and manage scoped `smcp_...` API keys |
| **Settings** | `/settings` | Configure IP allowlists, TOTP MFA, SSO/SCIM, external vaults, and webhooks |

## Workspace Control [#workspace-control]

Manage your workspace directly from a compatible AI assistant without exposing browser cookies:

- **In-Chat Workspace Control (`/api/mcp/control` & federated `/mcp`):** Exposes **28** `smartmcp__*` tools (diagnostics, catalog search, profile & binding management, skill scanning, CEL rule previews, approvals, quarantine review, harness inspection, and billing) plus **3** interactive MCP App panels (`workspace`, `approvals`, `harness`). Browser cookies are rejected (`401`); callers authenticate with OAuth 2.1 + DPoP or a scoped `smcp_...` API key. High-impact mutations (profile updates, connecting servers, editing/deleting bindings, changing provider OAuth configs, publishing/deleting skills, or modifying triggers) require human approval automatically when no explicit `allow` rule matches.
- **Admin Core Control (`/mcp/core`):** Exposes **13** operator tools strictly for workspace `owner`/`admin` roles or credentials carrying `mcp:admin`.
- **Verify with one read first:** After connecting, run a read-only call such as `smartmcp__workspace_overview` or `smartmcp__list_profiles` to confirm live access before making changes.

## Workspace RBAC Role Matrix

Assign roles in [Team](https://smartmcp.app/team), via `/api/v1/members`, or automatically via [SCIM 2.0](./enterprise.md):

| Capability | `owner` | `admin` | `security_reviewer` | `developer` | `viewer` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| Read profiles, topology, catalog & analytics | Yes | Yes | Yes | Yes | Yes |
| Authorize personal OAuth app connections (`user_delegated`) | Yes | Yes | Yes | Yes | Yes |
| Create/edit profiles, import MCP/OpenAPI, save shared credentials, manage Connected Agents & triggers | Yes | Yes | No | Yes | No |
| Dry-run CEL rules & test tools in Workbench | Yes | Yes | Yes | Yes | No |
| Approve/deny human approval requests, resolve quarantined tools & clear Runtime Taint Lock | Yes | Yes | Yes | No | No |
| Change security-posture flags (`taintLockEnabled`, `codeModeEnabled`, `dpopRequired`, memory limits, execution governance), manage cross-profile mounts, enable `orchestrator` delegation, re-pin drifted Agent Cards, or swap an OpenAPI server's domain | Yes | Yes | No | No | No |
| Mint admin keys, manage members, SSO/SCIM, webhooks & billing | Yes | Yes | No | No | No |
| Grant, change, or remove another `owner` | Yes | No | No | No | No |

> **Scoped API Keys:** A key bound to a specific profile cannot access other profiles, change team memberships, or modify billing. Non-admins can never mint or revoke `api:admin` or `mcp:admin` keys.

## Connection Lifecycle, Certification & OAuth Safeguards

- **16-state connection lifecycle & inline `test-read`:** SmartMCP surfaces exact connection states (`not_configured`, `configured`, `auth_required`, `expired`, `authorized`, `tools_discovered`, `test_read_verified`, `ready`, `no_tools_available`, `incomplete_discovery`, `limited_permissions`, `incompatible`, `degraded`, `stale_snapshot`, `error`, and `disabled`) across Dashboard, Catalog, Profiles, and Topology — never labeling an authenticated-but-empty, HTTP 403, or protocol-incompatible connection as **Ready**. Failed tool syncs preserve the prior tool snapshot explicitly as `stale_snapshot` rather than showing a false success banner, and **Test read** (`POST /api/v1/servers/{serverId}/test-read`) runs one zero-side-effect read-only check to confirm live account access.
- **`L1`–`L5` integration certification & independent health:** Every catalog integration separates historical verification depth (`L1 — Listed` through `L5 — Certified`, with `L5` reserved for recurring workflow certification) from live operational health (`operational`, `degraded`, `incident`, `unknown`).
- **Default-off Governance Labs (`/api/v1/governance/labs`):** Opt-in foundations for Autopilot, read-only Replay, Intelligence, Marketplace install gating, and caller-scoped Digital Twin context stay strictly disabled by default (`403 FEATURE_DISABLED`) until enabled by workspace operators.
- **Automatic client sync & instant disconnect:** OAuth 2.1 AI clients appear automatically in [Profiles](https://smartmcp.app/profiles) and Topology. Deleting a binding (`DELETE /api/v1/bindings/{bindingId}`) immediately revokes only that workspace's associated tokens and consents without affecting other workspaces.
- **1-click sign-in, refreshable grant lifecycle & safe refresh:** Concurrent calls on an expiring personal OAuth grant share a single refresh exchange so rotating tokens never collide. Refreshable personal OAuth grants whose short-lived access token has aged out **remain active** — SmartMCP transparently refreshes them on the next tool call or live **Test read** — and only transition to `expired` / reconnect-required when the refresh token itself expires, no refresh token was issued, or the provider rejects refresh. If your browser session expires mid-callback, SmartMCP redirects cleanly to `/login` without leaking OAuth codes in URLs.
- **Named Connected Accounts (`/api/v1/accounts`):** Users can link multiple personal accounts per provider (for example `work`, `personal`, or `billing`), pick an explicit optional default per profile, or target a specific account via `_meta["io.smartmcp/accountAlias"]` / `_meta["io.smartmcp/grantId"]`. SmartMCP enforces deterministic resolution with **zero silent fallback** (`ACCOUNT_SELECTION_REQUIRED` / `PINNED_ACCOUNT_UNAVAILABLE`) and surfaces active task and workflow dependencies before revoking an account.
- **Discovery sync failure recovery (`Retry discovery` & `Refresh tools`):** When authorization succeeds but tool discovery fails (reported as `discovery_failed`, `stale_snapshot`, or `limited_permissions`), SmartMCP keeps the error visible instead of masking it as Ready. For `upstream_403` permission errors, verify provider account scopes and click **Refresh tools**; for transient endpoint or protocol errors, inspect the connector in [Connections](https://smartmcp.app/catalog) or [Profiles](https://smartmcp.app/profiles) and click **Retry discovery** (or `POST /api/v1/tools` with `{"action":"sync"}`).
- **Origin-change & SSRF protection:** Re-importing an OpenAPI server with a new destination host requires admin approval and `confirmOriginChange: true` (`409` otherwise). Server probing is rate-limited (`20/min`), and `smartmcp__connect_server` blocks private/loopback/rebinding URLs before saving.
- **Compact chat outputs:** Workspace Control keeps responses lean—`smartmcp__inspect_harness` returns compact summaries (`< 16 KB` by default), server and skill listings paginate cleanly, and `smartmcp__diagnose` tells you clearly whether a workspace has no profiles or just needs a default profile selected.

## Invitations, Removal & Instant Revocation

- **Safe invitations:** Inviting an email creates a time-limited pending invite (`POST /api/v1/members`) without revealing whether that email already has an account. The recipient explicitly accepts under their verified email at `/invitations/accept`.
- **Self-service access requests & policy rollback:** Members can request connector access from [Catalog](https://smartmcp.app/catalog), and admins can roll back saved CEL policy revisions atomically in one transaction.
- **Immediate revocation on removal or role demotion:** Removing a member or lowering their role immediately revokes their workspace API keys, wipes and revokes their workspace OAuth grants (invalidating execution caches), and revokes their tenant-scoped tokens without disturbing their other workspaces.

## Light & Dark Appearance

Toggle **Light** or **Dark** mode anywhere in the storefront or dashboard (or via `⌘K`). Your choice saves locally with zero flash on load.

## Governed Inbound SaaS Triggers

Subscribe to signed webhooks from **93 trigger-ready integrations** in [Catalog](https://smartmcp.app/catalog) (**Triggers & Events**) or via `/api/v1/triggers`:

- Creating or editing triggers requires `owner`, `admin`, or `developer` access.
- Inbound deliveries (`POST /api/v1/triggers/ingest/{triggerId}`) enforce rate limits, constant-time token and HMAC signature verification (300 s replay window), secret scrubbing, and CEL filtering before emitting `smartmcp.trigger.fired` events or forwarding to SSRF-checked webhook targets.

## Plans & International Billing

Manage plans and quotas from [Usage](https://smartmcp.app/analytics) or `/api/v1/billing/*` (`api:admin`):

- **Pricing tiers (USD):** **Developer `$0`**, **Pro `$20/mo` (`$15/mo` annual)**, **Team `$129/mo` (`$99/mo` annual, 5 seats)**, **Business `$349/mo` (`$279/mo` annual, 10 seats)**, and **Enterprise (custom)**.
- **Global & regional checkout:** Supports **Polar.sh** (global cards, Apple Pay, Google Pay, tax handling), **Dodo Payments**, and **PayMongo** (cards, Google Pay, GCash, Maya, QR Ph) with self-service billing portals (`POST /api/v1/billing/portal`), redirect reconciliation (`POST /api/v1/billing/reconcile`), and signed, idempotent billing webhooks.

## Platform Owner Control Center (`/owner`)

For SmartMCP Cloud platform operators, `/owner` provides allowlisted, email-verified interactive cookie-only cross-tenant management (`Overview`, `Workspaces`, `Users`, `Product`, `Audit`, encrypted `Platform settings` via SmartMCP Managed Envelope KMS, and built-in `Operator guides`). API keys and Bearer tokens are always rejected (`403`).

## Troubleshooting & Recovery

Every MCP Gateway and Workspace Control error returns an **`X-SmartMCP-Trace-Id`** header alongside customer-safe structured fields (`codeKey` across 24 canonical failure categories, `component`, `retryable`, optional `retryAfterMs`, `requestId`, and `suggestedAction`). Start with the symptom you see and apply the least-privilege fix before retrying:

| Symptom | Likely cause | How to fix it |
| :--- | :--- | :--- |
| **Connection failed (`ssrf_blocked` / `-32042`)** | URL uses HTTP, private/loopback IP, or blocked redirect | Use a public HTTPS endpoint, or bridge local tools with `smartmcp-bridge proxy` |
| **Authentication expired (`401` / `-32001`)** | Expired OAuth grant, revoked API key, or expired session | Re-authorize the app in [Connections](https://smartmcp.app/catalog) or mint a fresh key in [Team](https://smartmcp.app/team) |
| **Missing permissions (`403` / `insufficient_scope`)** | Key lacks scope, bound to another profile, or bare `/mcp` needs a default profile | Check key scopes and `boundProfileId`, use `/mcp/{slug}`, or set a default profile in [Profiles](https://smartmcp.app/profiles) |
| **Tools missing after connecting** | Discovery has not finished (`discoveryStatus !== "observed"`), tool quarantined (`-32040`), or narrowing active | Sync tools in [Profiles](https://smartmcp.app/profiles), inspect [Approvals](https://smartmcp.app/approvals), or run `smartmcp__diagnose` |
| **Approval required (`input_required`)** | CEL rule, sensitive-write safeguard, or Runtime Taint Lock paused the call | Open [Approvals](https://smartmcp.app/approvals), inspect exact destination and arguments, and approve or deny once |
| **Memory disabled (`-32046`)** | ChronoGraph Vault is off by default on new profiles | Turn Memory on in [Home](https://smartmcp.app/dashboard) or [Profiles](https://smartmcp.app/profiles), then refresh client discovery |
| **Agent delegation blocked (`-32041`)** | Profile is `standard`/`worker`, hop limit reached, or loop detected | Enable `orchestrator` role (admin-only), set `maxDelegationDepth`, and remove cycles |
| **Rate limit exceeded (`429` / `-32048`)** | Per-key, per-IP, or plan quota reached | Wait for the `Retry-After` header and check quotas in [Usage](https://smartmcp.app/analytics) |
| **Tool timeout (`reconciliation_required`)** | Remote write timed out with an uncertain result | Do **not** blindly retry writes — check [Activity](https://smartmcp.app/audit) and the target app first |
| **Invalid client configuration** | Wrong profile slug, stale session, or mismatched protocol header | Re-copy your `/mcp/{slug}` URL from [Profiles](https://smartmcp.app/profiles) and check your client guide on [Plugins & Setup](https://smartmcp.app/resources/plugins#clients) |
