---
title: SmartMCP Cloud Platform Overview
description: Choose a profile endpoint, connect your tools, and manage discovery, permissions, and approvals in your workspace.
section: Platform
order: 1
---

# SmartMCP Cloud Platform Overview

A **SmartMCP profile** groups the apps, approval rules, and optional memory for one project behind a single URL—such as `https://smartmcp.app/mcp/engineering`. Connect your assistants once to that profile URL instead of pasting API keys into every editor.

Each call routes through SmartMCP with your profile's permissions, safety rules, and each connected app's account access. Start with the [Getting Started guide](./getting-started.md) to connect your first apps in two minutes.

## Cloud Endpoints

All endpoints are served over HTTPS on `https://smartmcp.app`:

| Surface | Path | Who uses it |
| :--- | :--- | :--- |
| **Named Profile MCP** | `/mcp/{profile_slug}` | AI assistants (Claude, Cursor, Codex, Antigravity, ChatGPT, and 30+ others) |
| **Default Profile MCP** | `/mcp` | Resolves your workspace's default profile (or a profile-bound key's profile) |
| **Immutable UUID Profile** | `/v1/p/{profile_id}` | Stable automation URL that never changes if a profile slug is renamed |
| **In-Chat Workspace Control** | `/api/mcp/control` | Manage connections, approvals, rules, and setup directly from chat (`28` tools + `3` interactive panels) |
| **Admin Core Control** | `/mcp/core` | Workspace admins & operators (`13` admin tools) |
| **Developer REST API** | `/api/v1/*` | Backend apps, CI pipelines, and custom integrations |
| **REST Tool Execution** | `/mcp/{profile_slug}/tools` | Plain HTTP discovery & tool calls for non-MCP clients |
| **Read-Only UTCP Manual** | `/mcp/{profile_slug}/utcp` | Machine-readable tool discovery manual for UTCP clients |
| **Universal Plugin Bundle** | `/plugins/*`, `/.claude-plugin/marketplace.json` | One-click setup bundles for **16** assistant harnesses (`v2026.12.1`) |
| **Public Discovery Feeds** | `/api/openapi.json`, `/.well-known/skills/index.json`, `/.well-known/agent-card.json`, `/.well-known/smartmcp-receipts-jwks.json` | OpenAPI 3.1 reference, [`agentskills.io`](https://agentskills.io/specification) Skills index, [A2A `v1.0`](https://a2a-protocol.org/latest/specification/) Agent Card, and offline Ed25519 receipt verification keys |

> If your workspace has multiple profiles and none is marked as the default, calling bare `/mcp` returns a clear `403` asking you to use `/mcp/{slug}` or mark one profile as default in [Profiles](https://smartmcp.app/profiles). Profile slugs `core`, `tools`, `health`, `status`, and `well-known` are reserved.

## What You Can Do With SmartMCP

- **Connect once across 36 AI clients & Named Connected Accounts:** Browse **533 audited catalog integrations** (**103** live-verified, **62** instant zero-auth, **93** trigger-ready, across **10** Starter Packs, **7 Quick-start Role Kits**, and **6 curated Business & Personal AI Team Packs**) with transparent **`L1`–`L5` certification levels** separated from live operational health, or import any custom MCP server or OpenAPI 3.1 API. Link multiple **Named Connected Accounts** per app (`work`, `personal`, `billing`) with explicit alias/default routing, **zero silent fallback**, and dependency checks before revocation. Confirm real account access with an inline zero-side-effect **Test read** across the **16-state connection lifecycle**, and connect via one URL across Claude, Cursor, Codex, Antigravity, ChatGPT, Gemini CLI, and custom apps using `@smartmcp/sdk` (TypeScript) or `smartmcp` (Python).
- **Stay in control with visual permissions, leases, budgets, compatibility monitoring & verifiable receipts:** Let reads run freely while destructive or sensitive writes pause automatically for human review in [Approvals](https://smartmcp.app/approvals). Author **Visual Field-Level Permissions** compiled into CEL rules (with human-admin posture-weakening locks and fail-closed taint checks), preview changes with **Zero-Write Policy Impact Simulation**, issue expiring **Temporary Task-Scoped Access Leases**, enforce **Hierarchical Execution & Spending Limits** across workspaces, profiles, workflows, and principals, and catch breaking or permission-broadening upstream schema changes through **Compatibility Monitoring**. Confirm real remote outcomes via **10-workflow independent read-only verification**, verify signed **Execution Receipts** offline against `/.well-known/smartmcp-receipts-jwks.json` (Ed25519 JWKS), inspect every error with a customer-safe `X-SmartMCP-Trace-Id` and 24-category failure code, and optionally enable an **Advisory AI Jury** (humans always decide) or opt-in default-off **Governance Labs** (`/api/v1/governance/labs`).
- **Keep secrets out of prompts and files:** Upstream credentials stay encrypted inside SmartMCP Vault and are attached only when calling the approved destination. Bundled client plugins also run local **Secret Guard** hooks to catch accidental API keys before they land in code or dotfiles.
- **Save context tokens honestly & measure reliability:** Start in **Native mode** (`native_progressive`) for small profiles, or switch large workspaces to **Hybrid** or **Meta-surface** mode with provider-aware multi-step discovery (returning an ordered `suggestedPlan` separating local drafts from remote writes and cleanly abstaining via `unavailableProviders` when a requested app isn't connected), compact responses, overflow paging, statistically grounded Adaptive Harness evaluations, **Workflow Reliability Scorecards** (Wilson 95% confidence intervals and `pass^k`), and **signed Net-ROI economics** that never hide overhead.
- **Manage tasks, handoffs & workspaces from chat or dashboard:** Track active, paused, and verified work in the **Unified AI Task Center** (`/tasks`) with comments, decisions, continuation, and signed receipts, pass work between assistants via single-use **Handoffs** (`/handoffs/[offerId]`), switch between **Lite** and **Advanced** views on [Home](https://smartmcp.app/dashboard) with native Light & Dark themes, or run diagnostics directly from chat via Workspace Control.
- **Add isolated sandboxes, local tools, agents, and memory when you need them:**
  - **SmartMCP Browser & Code Mode** run isolated cloud browser sessions and Python/Node scripts with zero secrets in memory.
  - **SmartMCP Desktop & CLI (`smartmcp-bridge`)** bridge local desktop apps, local `stdio` MCP tools, and loopback-only OAuth logins over secure outbound HTTPS.
  - **Connected Agents** coordinate your own remote A2A, BYOK model, local coding-agent, or local GPU workers with strict loop and depth limits.
  - **ChronoGraph Vault (`memory__*`)** is opt-in per profile (`off` by default) for conflict-safe shared project briefs, dated decisions, explainable recall (`explain: true`), **User-Controlled Memory Feedback & Correction** (`/api/v1/memory/feedback`), Lenses, and Spatial Canvas views.

## Documentation Map

- **[Getting Started](./getting-started.md)** — Create a profile, connect your first app, and run a verified tool call in two minutes.
- **[Developer API & Webhooks](./developer-api.md)** — Scoped API keys, TypeScript & Python SDKs, Hosted Connect Links, REST tool calls, and signed webhooks.
- **[Interactive OpenAPI 3.1 Reference](./api.md)** — Full HTTP endpoint reference and gateway error codes.
- **[MCP 2026-07-28 Protocol & Agent Delegation](./mcp-protocol.md)** — Exposure modes, URL narrowing, compact responses, interactive panels, and multi-agent coordination.
- **[Context Budget & Token Optimization](./token-optimization.md)** — Keep tool schemas lean, measure real token savings, and tune profile harnesses.
- **[UTCP 1.0 Discovery Manual](./utcp.md)** — Export read-only REST tool manuals for non-MCP runtimes.
- **[Zero-Trust Security & CEL Policy Cookbook](./security.md)** — Credential protection, Skills Firewall, human approvals, Runtime Taint Lock, and 22 ready-to-use CEL rules.
- **[ChronoGraph Vault & Memory Studio](./memory.md)** — Opt-in project memory, Standing Briefs, Scoped Directives, Lenses, Spatial Canvas, and Agent Muscle Memory.
- **[Hosted Sandboxes, SmartMCP Desktop & CLI](./sandboxes.md)** — Cloud browser, Code Mode, desktop automation, local `stdio` bridge, and CLI commands.
- **[Enterprise SSO, SCIM, BYOV & SIEM](./enterprise.md)** — SAML/OIDC SSO, directory sync, bring-your-own vault, IP allowlists, and SIEM streaming.
- **[Workspace Administration, RBAC & Billing](./workspace-admin.md)** — Team roles, member revocation, inbound triggers, plans, and troubleshooting.
- **[Plugins & Chat Control](https://smartmcp.app/resources/plugins)** · **[Integrations Directory](https://smartmcp.app/integrations)** · **[Changelog](https://smartmcp.app/changelog)** · **[Pricing](https://smartmcp.app/pricing)**
