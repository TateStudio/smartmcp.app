---
title: Getting started with SmartMCP
description: Create a profile, connect your first app, and run a verified tool call in Claude Code, Cursor, or ChatGPT in two minutes.
section: Onboarding
order: 2
---

# Getting started with SmartMCP

Connect your AI tools once through a single SmartMCP profile URL. Every tool call routes through SmartMCP with browser sign-in, encrypted credentials, team rules, and a central audit log — with zero local API keys pasted into editors.

## 2-Minute Quickstart

### Step 1: Create a profile and copy its URL

Sign in and open [Profiles](https://smartmcp.app/profiles) (or [Home](https://smartmcp.app/dashboard)). Create a profile — for example, `engineering` — and click **Copy profile URL** on [Home](https://smartmcp.app/dashboard) (or **Copy endpoint URL** in [Profiles](https://smartmcp.app/profiles)).

Your profile endpoint looks like:

```text
https://smartmcp.app/mcp/engineering
```

Using a named `/mcp/{slug}` URL keeps routing explicit across multiple profiles. If your workspace has multiple profiles and none is marked as the default, bare `https://smartmcp.app/mcp` returns an actionable `403` error prompting you to use `/mcp/{slug}` or mark a default profile in [Profiles](https://smartmcp.app/profiles). New profiles default to **Mode A (`native_progressive`)** for direct named-tool schemas and prompt-cache prefix stability, while large multi-app workspaces can opt into **Mode B (`meta_surface` or `hybrid`)** for on-demand discovery and compact token budgets (see [MCP 2026-07-28 Protocol & Exposure Modes](./mcp-protocol.md)).

### Step 2: Pick a Role Kit, AI Team Pack, or connect your first app

Open [Catalog](https://smartmcp.app/catalog) to start from one of **7 Quick-start Role Kits** (*Software developer*, *Business owner*, *Marketing team*, *Research assistant*, *Customer support*, *Personal productivity*, or *AI automation agency*) — each pre-selects recommended apps, `native_progressive` exposure, and a ready-to-run first prompt — or deploy one of **6 curated Business & Personal AI Team Packs** (*Software Development Team*, *E-Commerce Operations Team*, *Marketing Team*, *Personal Productivity Assistant*, *Customer Support Team*, or *Business Operations Team* via `/api/v1/team-packs`, installing paused read-only starter workflows and daily budget limits with zero automatic write grants), or attach any individual connector:

- **Zero-auth instant test (10 seconds):** Pick any **`Instant 1-click`** live-verified connector such as **Context7** (`https://mcp.context7.com/mcp`), **DeepWiki** (`https://mcp.deepwiki.com/mcp`), **Microsoft Learn** (`https://learn.microsoft.com/api/mcp`), **AWS Knowledge** (`https://knowledge-mcp.global.api.aws`), or **Cloudflare Docs** (`https://docs.mcp.cloudflare.com/mcp`) — or click the **Instant Dev Docs** starter pack.
- **OAuth 2.1 apps (1-click browser login):** Pick any live-verified OAuth connector (such as **GitHub**, **Linear**, **Notion**, **Stripe**, **Cloudflare**, **Sentry**, or **Gmail**) and click **Sign in with OAuth** to complete interactive consent in your browser.
- **Custom MCP server or OpenAPI spec:** Paste your own `mcp.json` block in [Profiles](https://smartmcp.app/profiles) or import an OpenAPI 3.1 spec from [Catalog](https://smartmcp.app/catalog).

Every catalog entry displays an honest **`L1`–`L5` certification badge** (`L1 — Listed`, `L2 — Connected`, `L3 — Discovered`, `L4 — Tested`, or `L5 — Certified`, with zero inflated `L5` claims) strictly separate from your personal connection status and independent live **operational health** (`operational`, `degraded`, `incident`, or `unknown`), so historical testing is never confused with your sign-in state or an active provider outage.

After connecting, click **Test read** (session-authenticated `POST /api/v1/servers/{serverId}/test-read`) to run one read-only-locked, zero-side-effect, zero-required-argument check that records `last_verified_read_*` evidence and advances the connection through SmartMCP's **16-state lifecycle** (`deriveConnectionLifecycle`) before opening your assistant.

### Step 3: Run your first tool call in Claude Code, Cursor, or ChatGPT

Attach the profile URL once in your AI client and run one read-only prompt (for example: *"List my open GitHub pull requests"* or *"Look up Next.js routing docs in Context7"*). You know setup succeeded when your assistant returns real data from that app and a matching request appears in [Activity](https://smartmcp.app/audit):

- **Claude Code:**
  ```bash
  claude mcp add --transport http smartmcp "https://smartmcp.app/mcp/engineering"
  # Or on paid plans, register directly as a web connector:
  # claude mcp add --web smartmcp "https://smartmcp.app/mcp/engineering"
  # Then run /mcp inside Claude Code to sign in with OAuth
  ```
- **Claude.ai (Web & Desktop):** Open **Settings → Connectors → Add custom connector** (or the unified **Plugins** sidebar on updated workspaces), set **Name** to `SmartMCP`, paste `https://smartmcp.app/mcp/engineering`, and click **Connect** to sign in with OAuth ([full Claude guide](https://smartmcp.app/connect/claude)).
- **Cursor:** Use the **Add to Cursor** 1-click button on the [Cursor setup guide](https://smartmcp.app/connect/cursor), or run `smartmcp-bridge init --client cursor --url "https://smartmcp.app/mcp/engineering"`.
- **ChatGPT:** Open **Apps & Plugins** (**ChatGPT Plugins → + → Add custom MCP server → Create as a plugin**, or **Settings → Apps & Connectors → Advanced → Developer Mode** when testing unpublished custom remote MCP servers), paste `https://smartmcp.app/mcp/engineering`, and choose **OAuth** ([full ChatGPT guide](https://smartmcp.app/connect/chatgpt)).
- **Grok Build & Agents Window (Grok 5 Beta):** Run `grok mcp add --transport http smartmcp "https://smartmcp.app/mcp/engineering"` for Terminal UI (`~/.grok/config.toml`), or configure `mcp.json` in **Agents Window** with Grok 5 Beta ([full Grok guide](https://smartmcp.app/connect/grok)).

SmartMCP ships **36 dedicated `/connect/[client]` setup guides** across **36 supported AI clients** — browse all of them on [Plugins & Chat Control](https://smartmcp.app/resources/plugins).

## Connect additional apps & local servers

SmartMCP supports four onboarding paths so cloud MCP servers, REST APIs, loopback-only OAuth apps, and local `stdio` tools all share the same profile URL.

### 1. Cloud OAuth 2.1, Named Accounts & Credentials vault

- **1-Click Cloud OAuth 2.1:** Click **Sign in with OAuth** in [Catalog](https://smartmcp.app/catalog) or [Profiles](https://smartmcp.app/profiles) to complete interactive consent (`POST /api/v1/servers/{serverId}/oauth/connect`). Each teammate gets an isolated personal grant (`user_delegated`), and you can revoke access anytime via **Disconnect** (`DELETE /api/v1/servers/{serverId}/oauth/disconnect`).
- **Named Connected Accounts (`work`, `personal`, `billing`, etc.):** Connect more than one personal account for the same app and assign a short alias and label in [Connections](https://smartmcp.app/catalog) or via `/api/v1/accounts`. Mark one optional default account per app, or pass `_meta["io.smartmcp/accountAlias"]` / `_meta["io.smartmcp/grantId"]` when running a tool. SmartMCP **never silently falls back** to another account if an alias is missing, ambiguous, or revoked, and displays active task/workflow dependencies before revoking an account.
- **Credentials vault secret / token:** Open the **Credentials vault** tab in [Connections](https://smartmcp.app/catalog), choose Bearer token, HTTP Basic, single custom header, or a multi-header JSON map, and seal the secret inside SmartMCP Vault — never paste raw vendor keys into editor config files. See the [Developer API](./developer-api.md) for scripted setup.

### 2. Import multiple servers with `mcp.json`

In [Profiles](https://smartmcp.app/profiles), paste a manifest with up to 32 HTTPS MCP servers at once:

```json
{
  "mcpServers": {
    "releases": { "url": "https://releases.example.com/mcp" },
    "design": { "url": "https://design.example.com/mcp" }
  }
}
```

Multi-region providers (such as Datadog, ElevenLabs, and Snyk Evo) expose data-residency selectors in the importer, and **27** catalog connectors include verified OpenAPI specs for one-step REST import.

### 3. Local loopback OAuth handoff (`smartmcp-bridge connect-oauth`)

Some providers (such as Canva or Dropbox) only accept OAuth callbacks on `127.0.0.1`. When detected, SmartMCP shows the exact handoff command:

```bash
smartmcp-bridge connect-oauth --server-id "<server-uuid>" --url "https://smartmcp.app"
```

The bridge completes browser sign-in locally in memory (**zero provider tokens touch local disk**) and seals the grant into SmartMCP Vault so every cloud and desktop client can use the app immediately.

### 4. Local `stdio` MCP bridge (`smartmcp-bridge proxy`)

Expose any local `npx`, `uvx`, Python, Node, or Docker `stdio` server into your profile with zero open inbound ports:

1. Register a server under **Connect a server → Local Bridge** in [Catalog](https://smartmcp.app/catalog) or [Profiles](https://smartmcp.app/profiles).
2. Run the generated relay command locally:

```bash
smartmcp-bridge proxy --server-id "<server-uuid>" --url "https://smartmcp.app" -- npx -y @modelcontextprotocol/server-filesystem .
```

Install `smartmcp-bridge` once (installer verifies SHA-256 checksums automatically):

```bash
# macOS / Linux
curl -fsSL https://smartmcp.app/install.sh | sh

# Windows (PowerShell)
irm https://smartmcp.app/install.ps1 | iex

# Homebrew (macOS / Linux)
brew install smartmcp/tap/smartmcp-bridge

# Sign in once via OAuth 2.1 Device Grant (stored in your OS keychain)
smartmcp-bridge login --auth-url https://smartmcp.app
```

See the [Sandboxes, Desktop & CLI guide](./sandboxes.md) for full `smartmcp-bridge` options.

## Verify every server before combining workflows

SmartMCP derives every server's readiness through **`deriveConnectionLifecycle`** across a unified **16-state connection lifecycle** (`not_configured`, `configured`, `auth_required`, `expired`, `authorized`, `tools_discovered`, `test_read_verified`, `ready`, `no_tools_available`, `incomplete_discovery`, `limited_permissions`, `incompatible`, `degraded`, `stale_snapshot`, `error`, and `disabled`) so an authenticated-but-empty, HTTP 403, or protocol-incompatible server is never mislabeled as **Ready**.

1. **Check live discovery (`discoveryStatus` & lifecycle state):** Confirm each connected server reaches `tools_discovered` or `ready` (`discoveryStatus: "observed"`) in [Profiles](https://smartmcp.app/profiles) or [Catalog](https://smartmcp.app/catalog), or run `smartmcp__diagnose` from chat to verify `verdict: "ready"` (`0` quarantined tools, `0` stale servers). Refresh with `POST /api/v1/tools` (`action: "sync"`) after granting OAuth or saving a Vault key — if a refresh fails, SmartMCP marks the connection `stale_snapshot` rather than showing a false success banner.
2. **Run an inline verified read (`test-read`):** Click **Test read** in [Catalog](https://smartmcp.app/catalog) or [Profiles](https://smartmcp.app/profiles) (or invoke session-authenticated `POST /api/v1/servers/{serverId}/test-read`) to execute one read-only-locked, zero-side-effect tool call, record `last_verified_read_*` evidence, and advance the connection from `tools_discovered` → `test_read_verified` → `ready` before chaining multi-app steps.
3. **Protect sensitive writes:** Prefer drafts where available, review exact arguments and the selected named account before approving a write, and check [Activity](https://smartmcp.app/audit) or `/tasks` before retrying an uncertain write.

## Manage everything from chat (plugins & clients)

Install the **Universal Plugin Bundle (`v2026.12.1`)** across **16 harnesses** from [Plugins & Chat Control](https://smartmcp.app/resources/plugins). Bundled plugins wire up Workspace Control and include local **Secret Guard** hooks that stop accidental raw API keys or private keys from being written into files or prompts:

- **Claude Code & Claude Desktop:** `claude mcp add --transport http smartmcp "https://smartmcp.app/mcp"` (or `claude mcp add --web` on paid plans), `/plugin marketplace add https://smartmcp.app/.claude-plugin/marketplace.json`, or the unified **Plugins** page ([Claude guide](https://smartmcp.app/connect/claude) · [Claude Desktop](https://smartmcp.app/connect/claude-desktop))
- **Cursor:** 1-click **Add to Cursor**, `/plugins/cursor`, or `smartmcp-bridge init --client cursor --url "https://smartmcp.app/mcp"` ([Cursor guide](https://smartmcp.app/connect/cursor))
- **Google Antigravity (Agent Plugins `1.1.0`):** `agy plugin install` with `/plugins/antigravity` (supports `agy plugin validate`, `PLUGIN_ROOT`/`PLUGIN_DATA` hooks, and Remote Agents / Web App sync), or `agy mcp add --type http smartmcp "https://smartmcp.app/mcp"` ([Antigravity guide](https://smartmcp.app/connect/antigravity) · [Python SDK](https://smartmcp.app/connect/antigravity-sdk))
- **ChatGPT & OpenAI Codex (`0.180.0+`):** Unified **Apps & Plugins** (`/plugins/chatgpt`, `/plugins/codex`, or `~/.codex/config.toml`; Codex CLI `0.180.0` natively tracks long-running MCP Tasks with live progress) ([ChatGPT guide](https://smartmcp.app/connect/chatgpt) · [Codex guide](https://smartmcp.app/connect/codex))
- **Grok Build & Agents Window (Grok 5 Beta):** `grok mcp add --transport http smartmcp "https://smartmcp.app/mcp"`, `grok mcp doctor smartmcp`, or Agents Window `mcp.json` ([Grok guide](https://smartmcp.app/connect/grok))
- **All detected editors at once:** `smartmcp-bridge init --client all --url "https://smartmcp.app/mcp" --skills --rules` (supports Kimi Code, Qwen Code, Muse Code, Devin, Factory Droid, Augment, Qoder, Pi, Kiro, OpenClaw, Hermes, Grok, Copilot, Gemini CLI, Goose, Perplexity, and more — browse all **36 guides** on [Plugins & Chat Control](https://smartmcp.app/resources/plugins)).

For custom apps and backend agents, install `@smartmcp/sdk` (TypeScript) or `smartmcp` (Python).

## Sign-in help

If sign-in, company access, or device pairing does not complete, start with the matching path below:

1. **Rejected email or password:** Check your saved email address and confirm you selected the right option (**Sign in** vs **Create account**). Passwords require at least 10 characters and are case-sensitive. Never share your password in support requests.
2. **GitHub or Google sign-in error:** If a social sign-in is cancelled or redirected back with an error banner, retry with the provider shown or sign in with your email and password if your account uses a different sign-in method.
3. **Company sign-in (SSO / SAML):** Ask your workspace administrator for both your **workspace slug** and **identity provider slug** (1–63 lowercase letters, digits, or hyphens). If you cancel or return with an error, use **Try company sign-in again** to start a fresh attempt.
4. **Device pairing error or expired code:** Device codes are short-lived and single-use. Request a fresh code from your CLI or desktop client, then select **Enter another code** on `/device` and review the new code before approving.
5. **Still stuck:** Contact [support@smartmcp.app](mailto:support@smartmcp.app) with the approximate time, workspace slug (if known), and any non-sensitive error message shown on screen. Never send passwords, pairing codes, tokens, or signed authorization URLs.

## How SmartMCP works under the hood

- **533 catalog connectors (`103` live-verified, `L1`–`L5` certified, `0` inflated `L5`s):** Includes **462** native MCP servers (`445` remote + `17` local bridges), **57** OpenAPI 3.1 REST presets (`27` with verified live specs), **13** hosted sandboxes, and **1** Unified SaaS Bridge — including **37** instant zero-auth remote MCPs (**62** zero-auth overall) and **93** trigger-ready apps across **10** Starter Packs, **7** Quick-start Role Kits, and **6** curated Business & Personal AI Team Packs.
- **Two governed MCP surfaces:** Profile endpoints (`/mcp/{slug}`) run your connected tools, while Workspace Control (`/api/mcp/control`) lets you inspect and administer your workspace from chat (`28` tools + `3` interactive panels; `/mcp/core` provides `13` admin tools).
- **Security built in by default:** OAuth 2.1 + PKCE + optional DPoP tokens, SmartMCP Managed Envelope KMS encryption, automatic human approval pauses on sensitive writes, Skills Firewall scanning, response secret scrubbing, and opt-in ChronoGraph Vault memory.

Next steps: read the [security guide](./security.md) for policy rules and approvals, the [protocol guide](./mcp-protocol.md) for exposure modes and compaction, or the [API reference](./api.md).
