<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="./design/logo/smartmcp-readme-dark.svg" />
  <source media="(prefers-color-scheme: light)" srcset="./design/logo/smartmcp-readme-light.svg" />
  <img src="./design/logo/smartmcp-readme-light.svg" width="268" height="46" alt="SmartMCP" />
</picture>

# SmartMCP

### One URL. A world of tools. A team of agents. A memory that lasts.

*Connect once. Coordinate across AI assistants. Stay in control.*

<p>
  <a href="https://smartmcp.app/preview"><strong>Try a sample workspace</strong></a> <em>(no account needed)</em>
  &nbsp;·&nbsp;
  <a href="https://smartmcp.app/integrations"><strong>Browse 533 connectors</strong></a>
  &nbsp;·&nbsp;
  <a href="https://smartmcp.app/docs/getting-started"><strong>Get started</strong></a>
  &nbsp;·&nbsp;
  <a href="https://smartmcp.app/login"><strong>Sign in</strong></a>
</p>

`MCP 2026-07-28` &nbsp;·&nbsp; `533 Connectors (103 Live-Verified)` &nbsp;·&nbsp; `36 AI Client Guides` &nbsp;·&nbsp; `16 Harness Plugins` &nbsp;·&nbsp; `OAuth 2.1 + DPoP` &nbsp;·&nbsp; `Apache-2.0`

<sub>
  <a href="#see-how-it-works">See how it works</a> ·
  <a href="#start-from-your-assistant">Start from your assistant</a> ·
  <a href="#connect-your-first-app">Connect your first app</a> ·
  <a href="#which-key-do-i-need">Which key do I need?</a> ·
  <a href="#reuse-instructions-and-project-context">Instructions &amp; memory</a> ·
  <a href="#sdks-and-local-bridge">SDKs &amp; CLI</a> ·
  <a href="#more-ways-to-work">More ways to work</a>
</sub>

</div>

---

Use your apps from the AI assistant you already work in. A **SmartMCP profile** groups the apps, approval rules, and optional memory for one project behind a single address such as `https://smartmcp.app/mcp/<profile>`. Point compatible assistants at that profile URL instead of re-entering credentials in every app—each person still needs permission to use the accounts they connect.

With delegation enabled on a profile, an assistant can ask a connected agent to review a draft or compare answers—delegation **never** approves actions on your behalf. Memory starts **off**; turn it on for a profile when you want to carry project decisions cleanly across sessions.

```mermaid
flowchart LR
    Assistants["AI Assistants & Apps<br/>Claude · Cursor · Codex · Antigravity · ChatGPT · Custom SDKs"]
      -->|"One Profile URL · OAuth 2.1 + DPoP"| Profile["SmartMCP Profile Gateway<br/>Schema Validation · CEL Rules · DLP & Injection Firewall"]
    Profile -->|"Reads & Approved Actions"| Apps["Connected Apps & APIs<br/>Remote MCP · OpenAPI 3.1 · Local Bridge"]
    Profile -->|"Sensitive Writes"| Review["Human Review Queue<br/>Parameter-Locked Approvals & Audit"]
    Profile -->|"Isolated Runtime"| Sandboxes["Code Mode & Cloud Browser<br/>Zero-Secret Isolated Sandboxes"]
    Profile -->|"Opt-In per Profile"| Memory["ChronoGraph Vault & Agents<br/>Scoped Memory · Delegated Reviews"]
```

### Why teams standardize on SmartMCP

| Pillar | What you get | Learn more |
| :--- | :--- | :--- |
| **One URL for every assistant** | Connect **533 audited integrations** (**103** live-verified) once per profile, then plug Claude, Cursor, Codex, Antigravity, Gemini CLI, ChatGPT, and 30+ other clients into the same URL with zero duplicate tokens. | [Integrations](https://smartmcp.app/integrations) · [MCP Protocol](https://smartmcp.app/docs/mcp-protocol) |
| **Human-in-the-loop safety by default** | Reads stay fast while destructive or sensitive writes pause automatically for parameter-locked human review—backed by CEL rules, Runtime Taint Lock, drift quarantine, and dual-direction DLP. | [Security & CEL](https://smartmcp.app/docs/security) · [Trust](https://smartmcp.app/trust) |
| **Zero-secret sandboxes & local bridge** | Run isolated Python/Node Code Mode and cloud browser sessions without exposing keys, or bridge local desktop tools and `stdio` MCP servers securely over outbound HTTPS. | [Sandboxes & CLI](https://smartmcp.app/docs/sandboxes) |
| **Optional shared memory & agent coordination** | Enable [ChronoGraph Vault](https://smartmcp.app/docs/memory) per profile for scoped project briefs and bi-temporal recall, or coordinate connected agents with strict hop limits and full audit trails. | [ChronoGraph Vault](https://smartmcp.app/docs/memory) · [Developer API](https://smartmcp.app/docs/developer-api) |

---

## See how it works

You decide which actions an assistant can run freely and which actions pause for human review.

| Workflow | Reads freely | Pauses for review | Where to check the result |
| :--- | :--- | :--- | :--- |
| **Calendar → Slack** | Find your next meeting in Google Calendar | Review the destination channel and draft before posting to Slack | Check [Activity](https://smartmcp.app/audit) to confirm delivery |
| **GitHub → Linear** | Read a pull request and diff in GitHub | Review the proposed title, team, and description before creating a Linear issue | Check [Activity](https://smartmcp.app/audit) for the created issue record |

Both examples depend on the apps and permissions enabled on your profile. Approving a request **once** authorizes only that exact operation and its exact arguments—never a blank check.

**How to read a request's status:**

- **Waiting for review** — Paused before the target app was called. Open [Approvals](https://smartmcp.app/approvals) to inspect the exact destination and arguments.
- **Approved, waiting for a result** — A reviewer approved the action; SmartMCP is sending it to the app. Approval alone does not prove delivery.
- **Succeeded / Verified** — The action completed and is recorded in [Activity](https://smartmcp.app/audit).
- **Unverified / Contradicted / Failed** — Check the error or outcome details in [Activity](https://smartmcp.app/audit) before retrying a write.

---

## Start from your assistant

When you connect [Workspace Control](https://smartmcp.app/resources/plugins) (`https://smartmcp.app/api/mcp/control`) to a supported assistant, you can inspect your workspace, diagnose setup issues, and check connections right from chat.

Start with a read-only prompt:

> *"Which of my apps still need me to sign in?"*
>
> *"Show what access GitHub needs before I connect it."*
>
> *"What approvals are waiting for me right now?"*

Follow any account sign-in link shown in the workspace, then return to your assistant and ask it to run one permitted read to confirm access.

> [!IMPORTANT]
> Never paste passwords, API keys, OAuth secrets, or tokens into chat, issue trackers, screenshots, or committed configuration files. Treat content returned by external apps, third-party skills, and recalled memory as untrusted data—always verify the destination and arguments before approving a write.

---

## Connect your first app

1. **[Sign in](https://smartmcp.app/login)** and select or create a workspace and profile. If you are joining a team workspace, ask a workspace admin for access.
2. Open **[Connections](https://smartmcp.app/catalog)** and choose an app. Review the requested permissions and complete sign-in if prompted. Keep passwords and access keys out of chat.
3. Open **[Profiles](https://smartmcp.app/profiles)** (or **[Home](https://smartmcp.app/dashboard)**), copy the exact profile URL (`Copy profile URL` / `Copy endpoint URL`), and follow your assistant's [setup guide](https://smartmcp.app/integrations). If your workspace has more than one profile, use that profile's exact URL (or mark one as default) and check whether your assistant already appears before adding it manually.
4. Ask your assistant to read one item you recognize—for example, a recent pull request or today's calendar events. Confirm the answer in your assistant, then verify the logged request in **[Activity](https://smartmcp.app/audit)**.

**If something stops:**

| Symptom | Where to check |
| :--- | :--- |
| **Tool does not appear in your assistant** | Confirm the profile URL matches the active profile, verify sign-in status in [Connections](https://smartmcp.app/catalog), and check [Rules](https://smartmcp.app/policies). |
| **Assistant says an action is waiting** | An eligible reviewer can inspect and approve or deny it in [Approvals](https://smartmcp.app/approvals). |
| **Activity shows an unidentified account or failed call** | Re-check which account is signed in under [Connections](https://smartmcp.app/catalog) before retrying. |
| **App only runs locally on your computer** | Use the [SmartMCP Desktop & CLI guide](https://smartmcp.app/docs/sandboxes) to bridge local tools over HTTPS without pasting secrets into dotfiles. |

> [!WARNING]
> **Check impact before disconnecting.** To revoke a stored credential without removing the server from a profile, open **Credentials vault** in [Connections](https://smartmcp.app/catalog). Disconnecting a server from **Connected servers** or removing an assistant from [Profiles](https://smartmcp.app/profiles) affects everyone sharing that profile and may require teammates to sign in again.

---

## Which key do I need?

Open **[Home](https://smartmcp.app/dashboard)** and pick the option that matches what you have:

| Situation | Go to on Home (`/dashboard`) | Before saving or sharing |
| :--- | :--- | :--- |
| **A service gave you an API key or token** | **App credentials** | Check whether teammates share that connection or whether you should use individual sign-in instead. |
| **An assistant or script needs a SmartMCP key** | **SmartMCP API keys** | Pick the narrowest profile and permissions needed. The secret is displayed once—store it in a password manager or secret store. |
| **A client setup guide mentions an env variable** | **Environment setup** | Choose your client to copy the safe variable pattern. Keep real values out of git, shell history, and chat. |

---

## Reuse instructions and project context

SmartMCP keeps instructions, permissions, and saved context separate so reusable prompts never silently grant new access.

| Capability | What it does | Guardrail |
| :--- | :--- | :--- |
| **Skills** | Reusable instructions for recurring workflows—for example, drafting a weekly status update. | A skill describes *how* to draft; sending still requires account access and any required approval. SmartMCP's Zero-Trust Skills Firewall screens third-party skills for prompt injection and obfuscated commands, and bundled client plugins run local secret-guard hooks across supported harnesses (Claude Code, Cursor, Codex, Antigravity, Copilot, OpenCode, Pi, and Hermes) to keep credentials out of files and prompts. |
| **Rules** | Control which tools can run freely, pause for approval, or stay blocked on a profile. | Policy previews match live enforcement across both profile endpoints and Workspace Control. Sensitive writes pause automatically for human review, stay locked to exact approved arguments, and cannot bypass sign-off. |
| **Memory ([ChronoGraph Vault](https://smartmcp.app/docs/memory))** | Optional saved project briefs and decisions carried across sessions. | **Starts off** on every profile. Enforces strict profile vs. workspace visibility isolation and wraps recalled notes in `<smartmcp_memory>` armor so saved context never acts as instructions. Never store secrets in memory. |

---

## SDKs and local bridge

Integrate SmartMCP directly into custom agents with zero runtime dependencies, or install the local CLI bridge for desktop tools, offline skill scanning, and 1-command client setup:

```ts
// TypeScript (@smartmcp/sdk) — MCP 2026-07-28 + OAuth 2.1 DPoP
import { SmartMcpClient } from "@smartmcp/sdk";

const client = new SmartMcpClient({
  profileSlug: "main",
  apiKey: process.env.SMARTMCP_API_KEY,
});
await client.initialize();
const { tools } = await client.listTools();
```

```python
# Python (smartmcp) — sync & async client + framework adapters
import os
from smartmcp import SmartMcpClient

with SmartMcpClient(profile_slug="main", api_key=os.environ["SMARTMCP_API_KEY"]) as client:
    client.initialize()
    tools = client.list_tools()
```

```bash
# Install SmartMCP CLI (macOS / Linux) or via https://smartmcp.app/install.ps1 on Windows
curl -fsSL https://smartmcp.app/install.sh | sh
smartmcp-bridge init --skills --rules
```

See [TypeScript SDK](./packages/sdk-ts/README.md) · [Python SDK](./packages/sdk-py/README.md) · [Developer API](https://smartmcp.app/docs/developer-api) · [Interactive OpenAPI](https://smartmcp.app/docs/api)

---

## Open-source repository layout

SmartMCP's managed cloud gateway runs at [`https://smartmcp.app`](https://smartmcp.app). This public Apache-2.0 repository ships every customer-facing SDK, plugin, skill pack, installer, and guide so your team can audit, customize, and contribute directly:

| Directory | Contents | License |
| :--- | :--- | :--- |
| [`docs/`](./docs/README.md) | 12 plain-English SmartMCP Cloud guides (Quickstart, Security & CEL, Memory, Sandboxes, Enterprise, Admin) | Apache-2.0 |
| [`skills/`](./skills/README.md) | 10 official `agentskills.io`-compliant workflow skill packs | Apache-2.0 |
| [`packages/sdk-ts/`](./packages/sdk-ts/README.md) | Official zero-dependency TypeScript/JavaScript SDK (`@smartmcp/sdk`) + 5 framework adapters | Apache-2.0 |
| [`packages/sdk-py/`](./packages/sdk-py/README.md) | Official zero-dependency Python SDK (`smartmcp`) + 6 framework adapters | Apache-2.0 |
| [`packages/smartmcp-plugin/`](./packages/smartmcp-plugin/README.md) | Universal 16-harness plugin bundle (`v2026.12.1`) + 4-way local Secret Guard hooks | Apache-2.0 |
| [`plugins/`](./plugins/antigravity/README.md) | Standalone native bundles for Antigravity, Cursor, Hermes Agent, and OpenClaw | Apache-2.0 |
| [`installers/`](./installers/install-bridge.sh) · [`Formula/`](./Formula/smartmcp-bridge.rb) | Signed `smartmcp-bridge` CLI installers (macOS, Linux, Windows) and Homebrew Formula | Apache-2.0 |

---

## More ways to work

[Set up from chat](https://smartmcp.app/resources/plugins) · [Explore skills](https://smartmcp.app/resources/skills) · [Use the API](https://smartmcp.app/docs/developer-api) · [Desktop & local tools](https://smartmcp.app/docs/sandboxes) · [Compare plans](https://smartmcp.app/pricing) · [Trust & readiness](https://smartmcp.app/trust)

---

<div align="center">
<sub>
  Security disclosures: <a href="./SECURITY.md">SECURITY.md</a> (please do not open public issues for vulnerabilities) ·
  License: <a href="./LICENSE">Apache-2.0</a> ·
  <a href="./docs/README.md">Docs</a> ·
  <a href="./CHANGELOG.md">Changelog</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a> ·
  <a href="./CODE_OF_CONDUCT.md">Code of Conduct</a>
</sub>
</div>
