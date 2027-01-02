---
title: Hosted Sandboxes, SmartMCP Desktop & CLI
description: Choose where a tool runs and how it reaches its provider. Connect hosted sandboxes, SmartMCP Browser, SmartMCP Desktop, or local CLI tools.
section: Execution
order: 10
---

# Hosted Sandboxes, SmartMCP Desktop & `smartmcp-bridge` CLI

Run `stdio` tools inside SmartMCP's managed zero-secret cloud sandboxes — including **SmartMCP Browser (`smartmcp_browser__*`)** and **Zero-Trust Code Mode** — or connect local tools and **SmartMCP Desktop (`smartmcp_desktop__*`)** through the `smartmcp-bridge` CLI.

## Choosing the Right Transport

- **Remote HTTPS MCP server:** Import its URL directly into your profile.
- **Command-based (`stdio`) server:** Use one of SmartMCP's managed hosted sandbox templates, or run it locally behind `smartmcp-bridge proxy` over outbound HTTPS.
- A regular website URL is not an MCP endpoint—verify each server connects cleanly before relying on it. One profile URL can mix remote MCPs, OpenAPI tools, hosted sandboxes, and local bridges seamlessly. [Profile setup](./getting-started.md)

## Managed Cloud Sandboxes (`smartmcp_browser__*`, Python, Node)

Pro, Team, Business, and Enterprise workspaces include **13 isolated hosted `stdio` templates** (Python `uv`, Node 26, **SmartMCP Browser**, `@playwright/mcp@0.0.87`, `@bytebase/dbhub@2.3.0`, `mcp-server-git==2026.12.18`, and more) running on isolated networks with **zero secrets in sandbox memory or environment variables**:

- **Zero-secret egress:** Outbound requests pass through SmartMCP's Egress Supervisor, which attaches encrypted credentials only at the verified destination boundary.
- **Zero-Trust Code Mode (`smartmcp_run_script`):** Opt-in profile script execution runs inside isolated Node 26 (runtime `--permission` model with zero file/network grants plus an isolated `vm` realm) and Python (restricted AST allowlist, file-size and core-dump limits, `15 s` timeout) workers—respecting active plan quotas (`429` + `Retry-After`) and Runtime Taint Lock.
- **SmartMCP Browser (`smartmcp_browser__*`) & Playwright (`@playwright/mcp@0.0.87`):** SmartMCP Browser runs in ephemeral isolated browser profiles (`--isolated`, service workers blocked, verbatim DNS checks with `5 s` timeouts) and returns compact accessibility trees with deterministic element refs (`@s<snap>:e<id>`) instead of heavy screenshot loops. If a page changes before an action, SmartMCP returns `STALE_REF` (`suggestedAction: "re_snapshot"`) so your agent never clicks the wrong element. Workspaces needing Playwright tooling can also mount the pinned Apache-2.0 `@playwright/mcp@0.0.87` sandbox template.
- **Fair quotas, lifecycle & structured diagnostics:** Hosted sandboxes and local `smartmcp-bridge` relays participate in SmartMCP's **16-state connection lifecycle** and inline **Test read** verification (`POST /api/v1/servers/{serverId}/test-read`). Metered concurrency and vCPU limits protect workspace stability (`-32043` + `Retry-After` on quota limits, `-32044` if an ephemeral worker resets), and every error carries `X-SmartMCP-Trace-Id` plus customer-safe `codeKey`, `retryable`, and `suggestedAction` fields.

## SmartMCP Desktop (`smartmcp_desktop__*`)

Built into `smartmcp-bridge`, **SmartMCP Desktop** provides governed local UI automation across Windows (UI Automation), macOS (Accessibility), and Linux (AT-SPI2):

- `smartmcp_desktop__snapshot` — Captures a compact accessibility tree with deterministic `@s<snap>:e<id>` refs while automatically skipping password and secure text fields before data leaves your device.
- `smartmcp_desktop__click` / `smartmcp_desktop__type` / `smartmcp_desktop__read` — Executes clicks, typing, and reads safely (passing values via environment variables with `STALE_REF` checks, `15 s` timeouts, and human approval rules).
- **macOS permissions:** Grant your terminal or IDE host **Accessibility** and **Automation → System Events** in *System Settings → Privacy & Security*, then confirm readiness with `smartmcp-bridge doctor`.

## Installing & Using `smartmcp-bridge`

Install the CLI in one command (SHA-256 verified) or via Homebrew, then sign in once via OAuth 2.1 Device Grant into your OS keychain:

```bash
# macOS / Linux
curl -fsSL https://smartmcp.app/install.sh | sh

# Windows (PowerShell)
irm https://smartmcp.app/install.ps1 | iex

# Homebrew (macOS / Linux)
brew install smartmcp/tap/smartmcp-bridge

# Sign in once
smartmcp-bridge login --auth-url https://smartmcp.app
```

### Everyday CLI Commands

```bash
# Configure all detected AI clients, install the 10 SmartMCP Agent Skills, and set up workspace rules
smartmcp-bridge init --url https://smartmcp.app/mcp --skills --rules

# Install skills only in the current repo (.agents/skills/)
smartmcp-bridge init --url https://smartmcp.app/mcp --skills --project

# Run read-only setup diagnostics
smartmcp-bridge doctor --json

# Watch gateway events locally (desktop notifications for approvals & quarantines)
smartmcp-bridge watch-events --profile engineering

# Inspect tools or discover by intent from the terminal
smartmcp-bridge tools --profile engineering --dense
smartmcp-bridge discover "create jira ticket" --profile engineering --format toon

# Preview or sync ChronoGraph Vault notes locally
smartmcp-bridge vault sync ./docs-vault --profile "$SMARTMCP_PROFILE_ID" --mode pull

# Scan a local skill or MCP manifest before installing (0–100 risk score + SARIF)
smartmcp-bridge scan ./skills/my-skill
smartmcp-bridge scan ./skills/my-skill --sarif > skill-scan.sarif

# Enable shell completions (zsh | bash | fish | pwsh)
eval "$(smartmcp-bridge completions zsh)"
```

## Local Loopback OAuth Handoff (`connect-oauth`)

For apps whose OAuth flow only allows `http://127.0.0.1:<port>/callback` (such as Canva or Dropbox), seal the grant directly into SmartMCP Managed Envelope KMS without saving tokens on your machine:

```bash
smartmcp-bridge connect-oauth --server-id "$SMARTMCP_SERVER_ID" --url https://smartmcp.app
```

The CLI opens your browser on a temporary local listener with PKCE `S256` and exact issuer validation, exchanges the code in memory, and sends the grant to `POST /api/v1/servers/{serverId}/oauth/grant` where SmartMCP verifies the provider metadata and syncs live tools.

## Local `stdio` Bridge (`proxy`)

Connect any local `npx`, `uvx`, Python, Node, or Docker `stdio` MCP server to your cloud profile with **zero open inbound ports**:

```bash
smartmcp-bridge proxy \
  --server-id "$SMARTMCP_SERVER_ID" \
  --url https://smartmcp.app \
  -- npx -y @modelcontextprotocol/server-filesystem .
```

The bridge discovers up to `256` local tools, streams tool calls outbound over HTTPS/SSE with automatic reconnect, and applies all of SmartMCP's schema checks, CEL rules, human approvals, secret scrubbing, and audit logging.

## Local & VPC Agent Bridge (`agent serve`)

Connect local coding agents (`bridge_acp`: Claude Code, Codex, Kimi, Gemini, OpenCode, Goose) or local GPU models (`bridge_ollama`: Ollama, LM Studio, vLLM) into your orchestrator profile over outbound-only HTTPS:

```bash
# Serve a local coding agent inside an isolated git worktree with a locked Worker Profile
smartmcp-bridge agent serve \
  --agent-id "$SMARTMCP_AGENT_ID" \
  --acp "kimi acp" \
  --worktree-root ./worktrees \
  --worker-mcp-url "https://smartmcp.app/mcp/worker-readonly"

# Serve a local GPU model via Ollama, LM Studio, or vLLM
smartmcp-bridge agent serve \
  --agent-id "$SMARTMCP_AGENT_ID" \
  --ollama qwen3-coder-next \
  --ollama-url http://127.0.0.1:11434/v1
```

Any permission prompt raised by a local coding agent automatically appears in SmartMCP [Approvals](https://smartmcp.app/approvals) for human review before sensitive writes run.
