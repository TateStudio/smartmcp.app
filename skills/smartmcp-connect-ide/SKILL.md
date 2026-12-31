---
name: smartmcp-connect-ide
description: Use when connecting any of 36 AI clients to SmartMCP, running bridge init/doctor/scan, or verifying MCP 2026-07-28 negotiated extensions.
---

# Connect Multi-Client AI IDEs & Harnesses to SmartMCP

## Choose the setup this assistant supports

Check the client version, the selected profile URL and the available sign-in methods before choosing a snippet. Ask before changing existing local configurations. Preserve unrelated servers and use only the requested client targets. If local commands are unavailable, give the matching setup steps in plain text.

Verify discovery in the actual client and try one permitted read. Check for a tool error inside a successful transport response. A client may support tools without panels, skills or background work. When a panel cannot open, name the equivalent action in SmartMCP and the result to look for.

Preview configurations across all **36 supported AI clients (`33` file-based targets)** with `smartmcp-bridge init --dry-run --url https://smartmcp.app/mcp` (add `--skills` to install all 10 verified SmartMCP Agent Skills into `~/.agents/skills/<slug>/SKILL.md`, `--skills --project` for repo-scoped `.agents/skills/`, and `--rules` for deduplicated global IDE governance rules), or call `smartmcp__get_client_setup` on `/api/mcp/control` (which resolves the target profile's live `defaultExposureMode` and stored client bindings via `exposureModeSource`: `binding` | `explicit` | `profile_default` | `generic_default`, validates `profileSlug` against `/^[a-z0-9-]{2,64}$/`, and returns `profile_not_found` for unknown slugs). To give one client access to multiple services, import those servers into one SmartMCP profile and point the client to `https://smartmcp.app/mcp/{profile_slug}` — on a multi-profile workspace without an explicit default, bare `https://smartmcp.app/mcp` returns an actionable `403` directing you to pass `/mcp/{slug}` or set `isDefault: true` via `smartmcp__update_profile`. After connecting, inspect `server/discover` for negotiated extensions (`io.modelcontextprotocol/skills`, `io.modelcontextprotocol/events`, `io.modelcontextprotocol/ui`, `io.modelcontextprotocol/files`, `io.modelcontextprotocol/tasks`).

## 1. Exposure Modes, Bridge CLI & First-Party Automation

| Mode / Capability | When to Use |
| :--- | :--- |
| **`native_progressive`** *(Default)* | Full JSON Schema 2020-12 constrained decoding, automatic `<= 38`-char client-safe tool compaction (with canonical fallback), mode-aware `smartmcp://catalog/map`, mandatory `readOnlyHint`/`destructiveHint`, SEP-2243 headers (`Mcp-Method`, `Mcp-Name`), SEP-1865 MCP Apps, and native `input_required` approvals. |
| **`meta_surface`** | Collapses large catalogs into compact SmartMCP virtual tools (`smartmcp_discover`, `smartmcp_execute`, `smartmcp_batch`, `smartmcp_context`). |
| **`hybrid`** | Pins frequent tools natively while routing long-tail discovery through `smartmcp_discover`. |
| **Skills over MCP (`SEP-2640`)** | Clients declaring `io.modelcontextprotocol/skills` discover verified playbooks via `skills/list` and read pinned SHA-256 bundles via `resources/read`. |
| **SmartMCP Desktop & Browser** | Governed UI automation via `smartmcp_desktop__{snapshot,click,type,read}` (`smartmcp-bridge run --desktop`) and `smartmcp_browser__{navigate,snapshot,click,type,read}` with `@s<snap>:e<id>` `STALE_REF` safety. |
| **Local Agent Relay (`agent serve`)** | Outbound-only bridge for local GPU models (`smartmcp-bridge agent serve --ollama <model>`) and local ACP coding agents (`--acp "<cmd>"`) with zero open inbound ports. |

## 2. One-Command Setup, Diagnostics & Pre-Install Skill Scan

```bash
# Auto-detect and configure installed AI clients + install the 10 SmartMCP skills & IDE rules
smartmcp-bridge init --url "https://smartmcp.app/mcp" --skills --rules

# Verify auth, gateway health, and client config syntax (strictly read-only, zero secret output)
smartmcp-bridge doctor

# Offline pre-install security scan of any local skill folder or MCP manifest (0–100 score + SARIF 2.1.0)
smartmcp-bridge scan ./skills/example --sarif

# Authorize loopback-only OAuth apps into SmartMCP Vault, or relay local stdio/loopback MCP servers
smartmcp-bridge connect-oauth --server-id <server-uuid>
smartmcp-bridge proxy --server-id <server-uuid> -- npx -y @modelcontextprotocol/server-filesystem .
```

**Client Plugin Secret Guard (`secret-guard.mjs` & standalone Cursor/OpenCode/Pi/Hermes parity):** Bundled SmartMCP client plugins — including the standalone Cursor plugin — match file, patch, notebook, and shell tool names across Claude Code (`Write`, `Edit`, `MultiEdit`, `NotebookEdit`, `Bash`), Cursor (`Write`, `Edit`, `StrReplace`, `Shell`), OpenAI Codex (`apply_patch`, `exec_command`, `shell_command`), and Antigravity (`write_file`, `edit_file`, `replace_file_content`, `multi_replace_file_content`, `run_command`, `run_shell_command`, `send_command_input`) to block high-confidence provider secrets (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`/`ASIA`, `smcp_`, `lin_api_`, `xox*`, `AIza`, `sk-proj-`, `npm_`, `pypi-`, `sntrys_`) and PEM private keys across **all** filenames — including bounded valid-JSON split-edit checks above `512 KB`, streaming chunk scans, and deeply nested payloads — while keeping generic case-insensitive `Bearer` and `API_KEY` assignment checks scoped to config files (`.env*`, `mcp*.json`, `*.jsonc`, `.dev.vars`, `wrangler.toml`/`.jsonc`, `secrets.yaml`, `*.tfvars`).

## 3. Per-Client Configuration Examples

### Claude Code & Unified Claude (Desktop / Claude.ai)
```bash
claude mcp add --transport http smartmcp "https://smartmcp.app/mcp"
# Optional marketplace plugin: /plugin marketplace add https://smartmcp.app/.claude-plugin/marketplace.json
# Then run /mcp inside Claude Code to complete OAuth 2.1 sign-in
```
- In `.mcp.json` / `~/.claude.json`, `"type": "http"` is required alongside `"url"` (tune on-demand tool loading with `ENABLE_TOOL_SEARCH`).
- In **Claude Desktop / Claude.ai**, open **Settings → Connectors → + Add custom connector** and add `https://smartmcp.app/mcp` (and optionally `https://smartmcp.app/api/mcp/control` for MCP Apps and `SEP-2640` skills). Only fall back to `mcp-remote` in `claude_desktop_config.json` when local stdio bridging is required.

### Google Antigravity IDE, CLI & Python SDK (`~/.gemini/config/mcp_config.json`)
Run `agy mcp add --type http smartmcp "https://smartmcp.app/mcp"` or install SmartMCP's first-party Antigravity plugin (`smartmcp-gateway`, `smartmcp-workspace` with `aux_pane`/`global` MCP Apps, rules, and pre-write secret-guard hook). Use canonical `"url"` (`"serverUrl"` accepted as legacy alias), and configure `tools.<name>.eager` (or `enabledTools` allowlists) to keep `smartmcp_discover`/`smartmcp_execute` eager on `meta_surface`/`hybrid` profiles:
```json
{
  "mcpServers": {
    "smartmcp": {
      "url": "https://smartmcp.app/mcp",
      "timeoutSeconds": 300,
      "tools": {
        "smartmcp_discover": { "eager": true },
        "smartmcp_execute": { "eager": true }
      }
    }
  }
}
```
For the **Antigravity Python SDK (`google.antigravity`)**, configure `McpStreamableHttpServer(url="https://smartmcp.app/mcp", headers={"Authorization": "Bearer $SMARTMCP_API_KEY"}, force_all_tools_eager=False)` with `CapabilitiesConfig(mcp_max_output_bytes=65_536)` inside `async with Agent(config) as agent:`.

### OpenAI Codex (`~/.codex/config.toml`) & ChatGPT Connectors
```toml
[mcp_servers.smartmcp]
url = "https://smartmcp.app/mcp"
default_tools_approval_mode = "writes"
startup_timeout_sec = 30
tool_timeout_sec = 60

[mcp_servers.smartmcp.tools.smartmcp_discover]
output_token_limit = 8000
```
Run `codex mcp add smartmcp --url "https://smartmcp.app/mcp"` then `codex mcp login smartmcp` (`--no-browser` for headless terminals; `--cloud` for Codex Cloud; supports `mcp_2026_07_28` and `defer_loading`). **Codex Desktop App** natively renders `ui://` MCP Apps. In **ChatGPT**, open **Settings → Apps & Connectors** (Developer Mode) and register `https://smartmcp.app/mcp` (and optionally `https://smartmcp.app/api/mcp/control`) via OAuth 2.1 CIMD/DCR.

### Cursor, VS Code, GitHub Copilot CLI & Gemini CLI
- **Cursor (`.cursor/mcp.json` / `~/.cursor/mcp.json`):** `{ "mcpServers": { "smartmcp": { "url": "https://smartmcp.app/mcp" } } }` (toggle with `/mcp enable smartmcp`).
- **VS Code (`.vscode/mcp.json` / `Code/User/mcp.json`):** `{ "servers": { "smartmcp": { "type": "http", "url": "https://smartmcp.app/mcp" } } }`.
- **GitHub Copilot CLI (`~/.copilot/mcp-config.json` / `.github/mcp.json`):** `copilot mcp add --transport http smartmcp "https://smartmcp.app/mcp"` — keep `"tools": ["*"]` and set `"deferTools"` as needed (e.g., `"deferTools": "never"` on `meta_surface`/`hybrid`; docs: `https://docs.github.com/en/copilot/how-tos/copilot-cli/adding-mcp-servers`).
- **Gemini CLI (`~/.gemini/settings.json` / `.gemini/settings.json`):** requires **`"httpUrl"`** (`"url"` is legacy SSE): `{ "mcpServers": { "smartmcp": { "httpUrl": "https://smartmcp.app/mcp" } } }`, or `gemini mcp add --transport http smartmcp "https://smartmcp.app/mcp"`.

### OpenClaw, Hermes Agent, AWS Kiro & xAI Grok
- **OpenClaw (`~/.openclaw/openclaw.json`):** nested `mcp.servers.<name>` with `"transport": "streamable-http"` and `"auth": "oauth"`, or `openclaw mcp add smartmcp --url "https://smartmcp.app/mcp" --transport streamable-http --auth oauth && openclaw mcp login smartmcp && openclaw mcp doctor smartmcp --probe`.
- **Hermes Agent (`~/.hermes/config.yaml`):** snake_case `mcp_servers:` with `protocol: auto`, `auth: oauth`, `timeout: 300`, or `hermes mcp add smartmcp --url "https://smartmcp.app/mcp" --auth oauth && hermes mcp login smartmcp && hermes mcp test smartmcp`.
- **AWS Kiro (`~/.kiro/settings/mcp.json`):** `kiro-cli mcp add --name smartmcp --url "https://smartmcp.app/mcp" --scope global` (`"disabled": false, "autoApprove": []`).
- **xAI Grok (`~/.grok/config.toml`, Grok Web Connectors & SDKs):** In **Grok Build**, configure `[mcp_servers.smartmcp]` in `~/.grok/config.toml` and run `/mcps` for OAuth 2.1 sign-in (or set `bearer_token_env_var = "SMARTMCP_API_KEY"`). For **Grok Web Connectors**, register `https://smartmcp.app/mcp` at `https://grok.com/connectors`. For programmatic calls, use official **`@xai-official/sdk`** (`import { mcp } from "@xai-official/sdk/tools"`) or Vercel AI SDK **`@ai-sdk/xai`** (`xai.tools.mcpServer(...)`).

### Kimi Code, Qwen Code, Meta Muse Code, Cline & Roo Code
- **Kimi Code (`~/.kimi-code/mcp.json` / `.kimi-code/mcp.json` project overrides):** Configure `{ "mcpServers": { "smartmcp": { "url": "https://smartmcp.app/mcp", "startupTimeoutMs": 30000, "toolTimeoutMs": 60000 } } }` and run `/mcp-config` → `/mcp-config login smartmcp` for OAuth 2.1 (control tool deferral with `"default_deferred"` or per-server `"deferred": false` for `meta_surface`/`hybrid`). For API-key auth, use **`"bearerTokenEnvVar": "SMARTMCP_API_KEY"`** (never `headers` with `${SMARTMCP_API_KEY}`, which Kimi sends literally without expansion).
- **Qwen Code (`~/.qwen/settings.json`):** uses **`"httpUrl"`** (do **not** pass stdio-only `"versionNegotiation"`), or `qwen mcp add --transport http smartmcp "https://smartmcp.app/mcp"`.
- **Meta Muse Code (`~/.config/muse/settings.json` only — no project-level `.muse/settings.json`):** requires `"schema_version": 1`, `"transport": "streamable_http"`, `"mode": "optional"`, and `"enabled": true` under `mcp_servers.smartmcp` (authenticate with `muse mcp login`; docs: `https://dev.meta.ai/docs/muse-code`).
- **Cline (`~/.cline/data/settings/cline_mcp_settings.json` / VS Code `globalStorage/saoudrizwan.claude-dev/settings/cline_mcp_settings.json`):** camelCase `"type": "streamableHttp"` + `"autoApprove": []`, and use **`Bearer ${env:SMARTMCP_API_KEY}`** for API-key header interpolation (not `${SMARTMCP_API_KEY}`), or `cline mcp add smartmcp --transport streamableHttp --url "https://smartmcp.app/mcp" --yes`.
- **Roo Code (`.roo/mcp.json` / VS Code `globalStorage/rooveterinaryinc.roo-cline/settings/mcp_settings.json`):** kebab-case `"type": "streamable-http"` + `"alwaysAllow": []` (`Bearer ${env:SMARTMCP_API_KEY}` for API-key headers).

### Goose, Amp, Warp, Raycast, JetBrains, OpenCode, DeepSeek, Perplexity & Additional Clients
- **Goose (`~/.config/goose/config.yaml`):** `extensions:` entry with `type: streamable_http` and `uri: "https://smartmcp.app/mcp"`. Use OAuth 2.1 (recommended) — Goose does **not** expand `${VAR}` in `config.yaml` `headers` (for static keys, inject via Goose keyring/CLI instead) and uses recipes/extensions rather than `SKILL.md`.
- **Amp (`~/.config/amp/settings.json`):** `{ "amp.mcpServers": { "smartmcp": { "url": "https://smartmcp.app/mcp" } } }` or `amp mcp add smartmcp "https://smartmcp.app/mcp"`.
- **Warp (`~/.warp/.mcp.json` / `.warp/.mcp.json`):** `{ "mcpServers": { "smartmcp": { "url": "https://smartmcp.app/mcp" } } }`; supports `.agents/skills/`. Interactive OAuth applies to Local Agents (Cloud Agents / Factories use a managed `warpId`).
- **Raycast:** Add remote HTTP + Dynamic OAuth via **Install MCP Server → HTTP (OAuth Type: Dynamic)** (`mcp-config.json` is opened via **Manage MCP Servers → Show Config File**; macOS/Windows only, no Linux client).
- **JetBrains AI & Junie / Air (`~/.junie/mcp/mcp.json`):** `{ "mcpServers": { "smartmcp": { "url": "https://smartmcp.app/mcp" } } }` (omit `"type"`); supports `/skills`.
- **OpenCode (`opencode.json`):** `{ "$schema": "https://opencode.ai/config.json", "mcp": { "smartmcp": { "type": "remote", "url": "https://smartmcp.app/mcp", "enabled": true } } }`.
- **DeepSeek Harness (`$DSH_HOME/cordis.patch.yml`):** global Cordis `- insert:` override (shipped profiles are `web` / `headless`; never edit auto-rewritten `cordis.yml`) with `transport: streamable-http` and Cordis `!!js` env expansion: ``Authorization: !!js '`Bearer ${process.env.SMARTMCP_API_KEY}`'`` (docs: `https://github.com/deepseek-ai/deepseek-harness`).
- **Perplexity (Connectors & Agent API):** For Perplexity Web / Pro / Enterprise, connect via OAuth 2.1 + PKCE/CIMD at **Settings → Connectors → Add Custom Connector** (official callback `https://www.perplexity.ai/rest/connections/oauth_callback`). For programmatic **Perplexity Agent API** `tools[]`, pass `{ "type": "mcp", "server_label": "smartmcp", "server_url": "https://smartmcp.app/mcp", "authorization": "Bearer $SMARTMCP_API_KEY", "defer_loading": true }` with `max_steps >= 6`.
- **Windsurf / Zed / Devin / Factory Droid / Augment / Qoder / Pi Agent / t3code / Orca:** Windsurf uses `"serverUrl"` (`~/.codeium/windsurf/mcp_config.json`); **Zed** uses `"context_servers"` and supports `@skill` (v1.4.2+); Devin (`devin mcp add`), Factory Droid (`droid mcp add ... --type http`), **Augment Code / Auggie** (`~/.augment/settings.json` / `auggie mcp add --transport http`, docs: `https://docs.augmentcode.com/cli/integrations`), Qoder (`~/.qoder/settings.json`), and Pi Agent (`pi mcp add` + `pi mcp login`) connect directly over Streamable HTTP; **t3code** (`https://github.com/pingdotgg/t3code`) inherits its underlying agent CLI config / project `.mcp.json` (does not own `~/.claude.json`); **Orca** (`https://orca.dev/`) uses project `.mcp.json` / *Settings → Repository → MCP servers* (does not own `~/.claude.json`).

## 4. Per-Request URL Narrowing

Restrict tool visibility downward without editing workspace profiles:
- `?servers=github,linear` — intersect active server allowlist
- `?tools=github__*,linear__get_*` — glob-narrow active tools (matches exposed aliases and canonical names)
- `?hide_sensitive=true` — recursively mask emails, phones, SSNs, JWTs, and secrets in responses

## 5. Red Flags — Never Do This

- Never wire individual upstream servers directly inside client configs when SmartMCP is active (bypasses CEL, Taint Lock, KMS, DLP, and audit).
- Never mix transport keys: `"streamableHttp"` (Cline) vs `"streamable-http"` (Roo Code / OpenClaw / DeepSeek) vs `"streamable_http"` (Goose / Meta Muse Code) vs `"httpUrl"` (Gemini CLI / Qwen Code) vs `"serverUrl"` (Windsurf; legacy alias in Antigravity).
- Never pass `${SMARTMCP_API_KEY}` inside Kimi Code `headers` (use `"bearerTokenEnvVar": "SMARTMCP_API_KEY"`), Goose `config.yaml` `headers` (use OAuth or Goose keyring/CLI), Cline `headers` (use `Bearer ${env:SMARTMCP_API_KEY}`), or DeepSeek Harness `cordis.patch.yml` (use ``!!js '`Bearer ${process.env.SMARTMCP_API_KEY}`'``).
- Never omit `"schema_version": 1` in Meta Muse Code (`~/.config/muse/settings.json` only), never pass `"startup_readiness"` in Codex (use `startup_timeout_sec = 30`), never pass stdio-only `"versionNegotiation"` in Qwen Code HTTP configs, and never edit auto-rewritten DeepSeek `cordis.yml` (use `$DSH_HOME/cordis.patch.yml`).
- Never commit raw `smcp_...` keys or pass tokens in URL query strings (`?token=`), and never interpolate `${CLAUDE_PLUGIN_ROOT}` / `${PLUGIN_ROOT}` directly into shell hook strings.

## 6. Verification Before Completion

Run read-only diagnostics, then confirm `tools/list` succeeds on the selected profile:
```bash
smartmcp-bridge doctor
curl -fsS -X POST "https://smartmcp.app/mcp/${SMARTMCP_PROFILE_SLUG}" \
  -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  -H "MCP-Protocol-Version: 2026-07-28" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}' | jq -e '(.error == null) and (.result.tools | type == "array")'
```
