# ![SmartMCP — One URL. A world of tools. A team of agents. A memory that lasts.](./design/readme/cover.svg)

<div align="center">

**Connect once. Coordinate across AI assistants. Stay in control.**

**[Try the demo](https://smartmcp.app/preview)** · **[Quick start](#connect-your-first-app)** · **[Integrations](https://smartmcp.app/integrations)** · **[Docs](https://smartmcp.app/docs/getting-started)**

</div>

SmartMCP is a managed [Model Context Protocol (MCP)](https://smartmcp.app/docs/mcp-protocol) gateway. Group your apps, agents, approval rules, and optional memory in a **project profile**. Use the same profile URL in ChatGPT, Claude, Codex, or your editor.

> **Example** &nbsp; “Check my work calendar for tomorrow’s design review. Draft a Slack update for `#studio` and let me review it before posting.”

Your assistant can look up the meeting and write the draft in chat with calendar read access alone. You decide whether to connect Slack and send it.

<div align="center">

[Walkthrough](#see-how-it-works) · [Team packs](#choose-a-team-pack) · [Rules](#set-the-rules) · [SDKs & API](#build-with-smartmcp)

</div>

## Connect your first app

[Explore the sample workspace](https://smartmcp.app/preview) without an account, or start with one of [533 catalog integrations](https://smartmcp.app/integrations). The catalog marks 103 as live-verified. Check your own account with a question you know the answer to.

1. **Choose a project.** [Sign in](https://smartmcp.app/login) and open [Profiles](https://smartmcp.app/profiles). Create a profile such as `studio` or select one you already use.
2. **Connect an app.** Open [Connections](https://smartmcp.app/catalog), pick Google Calendar or GitHub, and review the permissions. Sign in to the account you intend to use.
3. **Check access.** In **Profiles → Connected servers**, choose **Test read → Run test read** when available.
4. **Add your assistant.** Select **Copy profile URL** on [Home](https://smartmcp.app/dashboard). Follow your client’s guide below and sign in. Here’s the example address for `studio`.

   ```text
   https://smartmcp.app/mcp/studio
   ```

<div align="center">

[ChatGPT](https://smartmcp.app/connect/chatgpt) · [Claude](https://smartmcp.app/connect/claude) · [Codex](https://smartmcp.app/connect/codex) · [Cursor](https://smartmcp.app/connect/cursor) · [VS Code](https://smartmcp.app/connect/vscode) · [Gemini CLI](https://smartmcp.app/connect/gemini-cli) · **[All 36 setup guides](https://smartmcp.app/resources/plugins#all-36-client-guides-title)**

</div>

**Try your first read.** Ask *“What’s my next calendar event?”* or *“List my open GitHub pull requests.”* Compare the answer with the app, then find the matching request in [Activity](https://smartmcp.app/audit).

<details>
<summary><strong>Set up Codex, Claude Code, or Cursor from a terminal</strong></summary>

Replace the sample address with the exact URL you copied. Use the command for your assistant.

**Codex** *(CLI `0.180.0+` tracks long-running MCP Tasks live)*

```sh
codex mcp add smartmcp --url "https://smartmcp.app/mcp/studio"
codex mcp login smartmcp
```

**Claude Code** *(or `claude mcp add --web` on paid plans)*

```sh
claude mcp add --transport http smartmcp "https://smartmcp.app/mcp/studio"
```

Run `/mcp` inside Claude Code to sign in.

**Grok Build** *(Terminal UI & Agents Window with Grok 5 Beta)*

```sh
grok mcp add --transport http smartmcp "https://smartmcp.app/mcp/studio"
```

**Cursor with the [SmartMCP CLI](https://smartmcp.app/docs/sandboxes)**

```sh
smartmcp-bridge init --client cursor --url "https://smartmcp.app/mcp/studio"
```

Also supported via **ChatGPT Apps & Plugins**, **Antigravity Agent Plugins `1.1.0`**, and the unified **Claude Plugins** sidebar — see [all 36 setup guides](https://smartmcp.app/resources/plugins#all-36-client-guides-title).

</details>

<details>
<summary><strong>Use a public documentation source instead of a personal account</strong></summary>

In [Connections](https://smartmcp.app/catalog), choose a source such as Microsoft Learn that requires no separate provider sign-in. Ask *“Use Microsoft Learn to find the instructions for installing PowerShell on macOS. Link the source.”* Check the returned page and the request in [Activity](https://smartmcp.app/audit).

</details>

<details>
<summary><strong>Use separate work and personal accounts</strong></summary>

For apps that support multiple connected accounts, open **[Profiles](https://smartmcp.app/profiles) → Named connected accounts**. Give each connection a short alias like `work` or `personal`. Select **Save alias** and optionally **Set default**.

When a choice is ambiguous, select the account before continuing. If a task’s selected account is unavailable, reconnect it or review a new selection. SmartMCP won’t silently substitute another account.

</details>

## See how it works

The Studio team wants to announce tomorrow’s design review. Calendar holds the start time. An optional project note tells the assistant to use Manila time.

![Example workflow from Calendar and a saved time-zone preference through the Studio profile to a Slack draft for #studio. The draft is waiting for review.](./design/readme/studio.svg)

**1 · Find the time.** SmartMCP can suggest separate steps for the calendar lookup and the draft. Choose the `work` account. The assistant reads the event without editing it.

**2 · Review the draft.** The assistant prepares *“Design review starts at 2 PM Manila time tomorrow. See you there!”* You can edit it or ask a connected agent to double-check the time. The agent’s reply is a suggestion.

**3 · Decide whether to post.** If you ask to send and the rule requires approval, open [Approvals](https://smartmcp.app/approvals). Check the Slack account, channel, and exact text. **Approve once** covers only that request. Changing the channel or message requires a new decision.

**4 · Check delivery.** Look for Slack’s response in [Activity](https://smartmcp.app/audit). A supported independent check can confirm the message appeared in `#studio`. If the request times out, check the channel before you try again.

## Pick up work in another assistant

Reusing a profile gives a second assistant the same tool setup. To carry over an unfinished task, create a **continuation brief**.

1. Open an active task in [Tasks](https://smartmcp.app/tasks) and choose **Continue in another assistant**.
2. Select **Switch assistant (keep ownership)**, then **Create continuation brief**.
3. Review the information you’re sharing. Use the one-time protected link or copy the text instruction into a compatible assistant.

> “Where did we leave the Studio update? Show me what’s complete and what still needs my approval.”

The brief carries permitted task context. Your private conversation history, credentials, and approvals stay separate. Client support varies. Keep one-time links private.

<details>
<summary><strong>Share a summary, transfer responsibility, or ask agents to work together</strong></summary>

| Your goal | What to choose |
| :--- | :--- |
| Give a teammate an update | **Share read-only summary** leaves you responsible for the task. |
| Hand off the next step | **Transfer responsibility to teammate** creates an offer. The recipient accepts it and uses their own access. |
| Assign a specific step to an agent | **Assign bounded service agent** limits the assignment to an eligible agent. |
| Keep the team in sync | Use **Task discussion** and **Decisions & blockers** to record what changed and who needs to act. |

With [delegation enabled](https://smartmcp.app/docs/mcp-protocol), ask up to 12 eligible agents to work in parallel, compare independent reviews, or pass completed work along in sequence. For example, one agent can review a pull request while another checks the release notes. Review each result before deciding what to publish.

</details>

## Choose a team pack

**Starting from scratch?** The seven Role Kits in [Connections](https://smartmcp.app/catalog) suggest apps for your role. **Want a repeatable workflow?** Start with one of six Team Packs in [Profiles](https://smartmcp.app/profiles).

| Team pack | First workflow |
| :--- | :--- |
| Software Development | Summarize open **GitHub** issues for the daily engineering update. |
| E-Commerce Operations | Review **Stripe** invoices and flag payment issues. |
| Marketing | Find campaign notes in **Notion** and draft the weekly digest. |
| Personal Productivity | Prepare a morning briefing from **Google Calendar**. |
| Customer Support | Review **Gmail** threads and draft an escalation summary. |
| Business Operations | Turn open **Linear** issues into a weekly operations briefing. |

In **Business & Personal AI Team Packs**, select the workflows, review permissions, and choose **Install least-privilege pack**. Workflows start **paused** with read-only defaults and Memory off. Connect the required accounts and review limits before enabling a schedule.

To share your own setup, use **Shareable & versioned team profiles**. Teammates can review permission changes between versions and connect their own accounts. Credentials stay out of the package.

## Set the rules

Open [Rules](https://smartmcp.app/policies) to choose **Allow**, **Ask me**, or **Block**. The controls you can change depend on your workspace role.

| What you want | Control to use |
| :--- | :--- |
| “Ask before sending to an external address.” | **Visual permission builder** · Set conditions on supported fields or mask sensitive results. |
| “Show me what would break if I changed this rule.” | **Policy impact simulation** · Compare examples, saved tests, or available history without calling the app. Missing information can leave a decision unknown. |
| “Let this agent review the repository for one hour.” | **Temporary access leases** · Limit the task to selected tools, a duration, and a call count. Choose read-only access. |
| “Stop after 20 calls or two changes.” | **Spending & execution limits** · Set budgets for calls, writes, tokens, or estimated spend. The provider’s final bill can differ. |
| “The issue tracker changed its tools.” | **Compatibility monitor** · Inspect affected workflows and test a proposed replacement with zero writes. |

### Choose what the next session remembers

[Skills](https://smartmcp.app/resources/skills) describe **how to work**, such as the format of a weekly update. Rules decide **what’s allowed**. [ChronoGraph Vault](https://smartmcp.app/docs/memory) keeps **decisions you choose to save**.

Memory starts **off** for each profile. Turn it on when you want a preference like *“Use Manila time for design reviews”* available in later sessions. With Memory off, include the time zone in your prompt.

In [Memory Studio](https://smartmcp.app/memory), inspect the source and audience of a note. Use **Not relevant** when a true note was a poor match. Use **Mark outdated** or **Correct & supersede** when the fact itself changed.

## Check what actually happened

Open a task’s **Execution receipt** to see the actions, approvals, usage, and verification results. Export a redacted copy in Markdown or JSON.

> **Example receipt · Partially verified**
>
> Two of three issue updates were confirmed by reading the issues back. The third request returned success, but its new label hasn’t been confirmed. Check that issue before repeating the change.

| Evidence | What it tells you |
| :--- | :--- |
| **Approved** | A reviewer authorized the exact request. |
| **Reported success** | The app or worker says it completed the operation. |
| **Independently verified** | A separate check confirmed the expected result. Support depends on the app and available read access. |
| **Contradicted** | The observed result conflicts with the expected change. Inspect the evidence before proceeding. |
| **Valid signature** | The signed record passes its integrity check. Delivery has its own verification result. |

**Catch a mistake next time.** In [Tasks](https://smartmcp.app/tasks), choose **Save as regression test**. Review the redacted example and specify the result you expected.

**See if the fix helped.** In [Analytics](https://smartmcp.app/analytics) → **Workflow reliability scorecards**, compare completion, verification coverage, retries, human intervention, latency, and known costs. Check how many runs each score covers.

<details>
<summary><strong>Explore optional Labs features</strong></summary>

Labs start **off**. Availability depends on workspace configuration.

- [Autopilot](https://smartmcp.app/autopilot) schedules bounded workflows.
- [Replay](https://smartmcp.app/replay) compares recorded examples without repeating external changes.
- [Intelligence](https://smartmcp.app/intelligence) presents recommendations for review.
- [Marketplace](https://smartmcp.app/marketplace) checks packages before installation.
- **Digital Twin** keeps confirmed facts separate from inferences in an optional personal snapshot.

</details>

## Build with SmartMCP

Use the **profile URL** to work with your apps. Add **[Workspace Control](https://smartmcp.app/resources/plugins)** to manage the setup from chat. Try asking *“Which connections need me to sign in?”* or *“What approvals are waiting for me?”* The plugin bundle covers 16 client environments.

| Interface | Path on `smartmcp.app` or guide |
| :--- | :--- |
| Project tools | `/mcp/studio` for the example profile |
| Workspace Control | `/api/mcp/control` |
| REST API · 158 paths and 276 operations | [Interactive reference](https://smartmcp.app/docs/api) · [OpenAPI JSON](https://smartmcp.app/api/openapi.json) |
| MCP `2026-07-28` | [Protocol and client modes](https://smartmcp.app/docs/mcp-protocol) · [Token usage](https://smartmcp.app/docs/token-optimization) · [MCP `2026-07-28` spec](https://modelcontextprotocol.io/specification/2026-07-28) |
| Skills & agent interop | [`agentskills.io`](https://agentskills.io/specification) · [A2A `v1.0`](https://a2a-protocol.org/latest/specification/) · [ACP](https://agentclientprotocol.com/) · [UTCP `1.0`](https://github.com/universal-tool-calling-protocol/utcp-specification) |
| Signed receipts | [Public verification keys](https://smartmcp.app/.well-known/smartmcp-receipts-jwks.json) |

<details>
<summary><strong>Discover tools for a multi-step request</strong></summary>

The default mode exposes native tools progressively. For a client using `meta_surface` or `hybrid`, pass these arguments to `smartmcp_discover`.

```json
{
  "intent": "Find tomorrow's meetings in Google Calendar and draft a Slack update for my team.",
  "detail": "compact",
  "limit": 5
}
```

Discovery makes no changes. For a multi-step request, inspect `_meta["io.smartmcp/discovery"].suggestedPlan` when present. Look for a calendar read and a local draft. Posting to Slack is a separate action.

</details>

The examples below list the first page of tools available to the `studio` profile. Replace `studio` with your profile slug and provide a scoped `SMARTMCP_API_KEY` through your environment.

<details>
<summary><strong>TypeScript</strong> · <code>@smartmcp/sdk</code></summary>

```sh
npm install @smartmcp/sdk
```

```ts
import { SmartMcpClient } from "@smartmcp/sdk";

const client = new SmartMcpClient({
  profileSlug: "studio",
  apiKey: process.env.SMARTMCP_API_KEY,
});

try {
  await client.initialize();
  const { tools } = await client.listTools();
  console.log(tools.map((tool) => tool.name));
} finally {
  await client.close();
}
```

[TypeScript SDK guide](./packages/sdk-ts/README.md)

</details>

<details>
<summary><strong>Python</strong> · <code>smartmcp</code></summary>

```sh
python -m pip install smartmcp
```

```python
import os
from smartmcp import SmartMcpClient

with SmartMcpClient(
    profile_slug="studio",
    api_key=os.environ["SMARTMCP_API_KEY"],
) as client:
    client.initialize()
    print([tool["name"] for tool in client.list_tools()["tools"]])
```

[Python SDK guide](./packages/sdk-py/README.md)

</details>

<details>
<summary><strong>Bring a local tool or an existing API</strong></summary>

Use [SmartMCP Desktop and the CLI](https://smartmcp.app/docs/sandboxes) to connect a local tool through an outbound bridge. For an existing service, [import an HTTPS MCP server or OpenAPI specification](https://smartmcp.app/docs/getting-started). Start with a narrow read and inspect the result before enabling changes.

</details>

## Troubleshooting

<details>
<summary><strong>My assistant can’t see an app</strong></summary>

Check the profile URL in [Profiles](https://smartmcp.app/profiles), confirm the account in [Connections](https://smartmcp.app/catalog), and run **Test read**. Check [Rules](https://smartmcp.app/policies) for restrictions. Refresh tool discovery in the assistant after changing the profile.

</details>

<details>
<summary><strong>Which key do I need?</strong></summary>

Use browser sign-in when available. On [Home](https://smartmcp.app/dashboard), choose **App credentials** for a key issued by an app, **SmartMCP API keys** for a script calling SmartMCP, or **Environment setup** for a client configuration guide.

Limit keys to the profile and permissions needed. Keep passwords, keys, and tokens out of chat, saved memory, screenshots, and source control.

</details>

<details>
<summary><strong>A task stopped or a change timed out</strong></summary>

Open [Tasks](https://smartmcp.app/tasks) to check for a missing input or [pending approval](https://smartmcp.app/approvals). If a change might already have reached the provider, inspect the destination and [Activity](https://smartmcp.app/audit) before trying again. Keep the `X-SmartMCP-Trace-Id` for support.

</details>

<details>
<summary><strong>I need to disconnect a shared app</strong></summary>

Check who uses the connection first. To revoke one credential, open **Credentials vault** in [Connections](https://smartmcp.app/catalog). Removing a server from a shared profile affects everyone using it.

</details>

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

[Developer API](https://smartmcp.app/docs/developer-api) · [Workspace administration](https://smartmcp.app/docs/workspace-admin) · [Security](https://smartmcp.app/docs/security) · [Trust center](https://smartmcp.app/trust) · [Changelog](https://smartmcp.app/changelog) · [Plans](https://smartmcp.app/pricing)

Please [report security concerns privately](./SECURITY.md).

<div align="center">
<sub>
  License: <a href="./LICENSE">Apache-2.0</a> ·
  <a href="./docs/README.md">Docs</a> ·
  <a href="./CHANGELOG.md">Changelog</a> ·
  <a href="./CONTRIBUTING.md">Contributing</a> ·
  <a href="./CODE_OF_CONDUCT.md">Code of Conduct</a>
</sub>
</div>
