---
title: MCP 2026-07-28 Protocol & Token Engine
description: Choose how clients discover tools, narrow a request to selected servers, and handle approvals, panels, and multi-agent delegation.
section: Protocol
order: 5
---

# MCP 2026-07-28 Protocol & Token Engine

SmartMCP speaks the stateless **MCP `2026-07-28`** core natively over Streamable HTTP — including `server/discover`, **`SEP-2243`** (`Mcp-Method` / `Mcp-Name` routing headers), **`SEP-2549`** discovery/read caching semantics, **`io.modelcontextprotocol/tasks`**, **`io.modelcontextprotocol/ui`**, **`SEP-2640`** skills, and **`SEP-3415`** async events — while supporting legacy **`2025-11-25`** clients in an isolated compatibility layer. It also connects smoothly to upstream MCP servers pinned to earlier protocol versions (`2025-11-25`, `2025-06-18`, `2025-03-26`, or `2024-11-05`) with automatic fallback and stateless session recovery.

## Discovering tools on a profile

Point your assistant to your named profile URL (for example `https://smartmcp.app/mcp/engineering`) and call **`server/discover`** (or `initialize` + `tools/list`).

- If your workspace has multiple profiles and none is marked default, calling bare `/mcp` returns a clear `403` guiding you to use `/mcp/{slug}` or set a default profile in [Profiles](https://smartmcp.app/profiles).
- Refresh discovery after adding a connector, changing an alias, or updating Adaptive Harness rules.
- Adopted profile instructions and narrowing rules from [Test a tool](https://smartmcp.app/workbench) apply automatically across every assistant connected to that profile.

## Choose an Exposure Mode

Configure how tools appear to your model per profile (`PATCH /api/v1/profiles/{profileId}`) or per connected client:

| Mode | How tools are exposed | Best for |
| :--- | :--- | :--- |
| **`native_progressive`** *(Default)* | Lists verified namespaced tools (`github__create_issue`) directly with full JSON Schema validation, interactive MCP Apps, and native approval dialogs. | Focused profiles (`<= 30` tools) that want zero extra discovery turns. |
| **`meta_surface`** | Exposes **4 compact meta-tools** (`smartmcp_discover`, `smartmcp_execute`, `smartmcp_batch`, `smartmcp_context`, plus `smartmcp_run_script` if Code Mode is enabled) so agents look up only the tools they need. | Large workspaces (`100+` tools) or clients with strict tool limits. |
| **`hybrid`** | Pins your top **15** most-used tools (plus `memory__recall` and `memory__remember` when memory is enabled) alongside the 4 meta-tools for everything else. | Teams wanting instant access to everyday tools plus on-demand long-tail search. |

- **Automatic clean naming:** Tools are namespaced by server slug (`{slug}__{tool}`), and overly long upstream names are safely shortened to `<= 38` characters so every editor loads them cleanly.
- **Provider-aware discovery, abstention & multi-step `suggestedPlan` metadata:** In `meta_surface` or `hybrid` mode, `smartmcp_discover` matches connected tools by plain-English intent (`names_only`, `compact`, or `full`, bounded by `max_schema_tokens`, default `8,000`). If your intent explicitly names a provider that is not connected on the active profile, SmartMCP abstains cleanly instead of returning unrelated fallback tools — reporting `unavailableProviders` and `fallbackReason: "named_provider_not_connected"` so your assistant knows to connect that app rather than calling the wrong tool. Authorized non-capped callers can also inspect per-hit ranking reasons (`provider_match`, `action_match`, `required_argument_fit`, `confidence`) via `explain: true`. When an intent spans multiple actions or dependencies, discovery also attaches bounded **`suggestedPlan`** metadata inside `_meta` (`originalQuery`, ordered `clauses` with `actionClass`, `resourceClass`, `objectReference`, `timeConstraints`, `requiredArguments`, `missingArguments`, `accountHint`, `dependencyIds`, `externalEffect`, `approvalRequirement`, `confidence`, and `ambiguityReasons`, plus `externalWritesRequired`, `requiresClarification`, `clarificationReasons`, and `hasLocalDraftOnlyStep`) so assistants can clarify gaps and keep drafts separate from approval-gated writes.
- **Bounded execution & batching:** `smartmcp_execute` caps single reads via `max_response_tokens`, and `smartmcp_batch` runs up to `16` calls in `parallel` or `chain` mode (`$steps.<id>.<path>`) within `max_batch_tokens` (`512`–`16,000`, default `12,000`).
- **Invocation governance `_meta` selectors (`accountAlias`, `grantId`, `temporaryLeaseId`):** Callers invoking `tools/call` may pass optional SmartMCP metadata inside `params._meta`:
  - `"io.smartmcp/accountAlias"` (`1..=64` non-control chars, e.g. `"work"` or `"personal"`) and/or `"io.smartmcp/grantId"` (UUID; plus optional `"io.smartmcp/taskGrantId"`) — pins execution to a specific named connected account. SmartMCP **never silently falls back** to another account if the selected alias or grant is missing, ambiguous, or revoked.
  - `"io.smartmcp/temporaryLeaseId"` (UUID; optional `"io.smartmcp/requestedResource"` and `"io.smartmcp/taskId"`) — binds the call to an active, time-bounded temporary task access lease enforcing its explicit tool allowlist, resource scope, and call cap.

```json
{
  "jsonrpc": "2.0",
  "id": 1,
  "method": "tools/call",
  "params": {
    "name": "smartmcp_discover",
    "arguments": {
      "intent": "create github pull request or list issues",
      "limit": 5
    }
  }
}
```

## Narrowing a Request via URL Parameters

Need a tighter toolset for a single task or subagent without creating a new profile? Append query parameters to your profile URL (narrowing only restricts access—it never widens permissions):

- `?tools=github__list_*,github__get_*` — allow only tools matching these glob patterns
- `?servers=github,linear` — limit the session to specific connected servers
- `?hide_sensitive=true` — mask emails, phone numbers, card numbers, and tokens in tool responses

## Compact Responses & Overflow Paging

Large upstream JSON payloads (such as huge issue lists or market feeds) are compacted automatically without an extra LLM call:

1. Uniform JSON arrays convert cleanly into compact tabular format to remove repeated keys.
2. Oversized responses trim to your profile's token budget (default `4,000` tokens) without duplicating the payload twice on the wire.
3. The full sanitized result is saved into encrypted temporary storage (unless HIPAA Zero-Payload Retention is enabled), and your assistant receives a lightweight link to read specific slices on demand:

```text
smartmcp_context(action="read_artifact", uri="smartmcp://artifact/0194f1a2-7b1e-7c01-9a22-4f8c1d0e9b11", jsonpath="$.items[0:5]")
resources/read -> smartmcp://artifact/0194f1a2-7b1e-7c01-9a22-4f8c1d0e9b11?offset=0&limit=4000
```

## MCP `2026-07-28` Extensions & Interactive Surfaces

SmartMCP negotiates capabilities cleanly on `server/discover` and falls back to plain text on CLI clients that do not render panels:

- **Approvals & Elicitation (`url` and `form`):** Sensitive writes pause cleanly with `resultType: "input_required"`, a direct browser approval link (`/approvals?requestId=...`), and parameter-locked confirmation (`sha256(canonical_args)`). Upstream OAuth sign-ins also open native one-click browser prompts when your client supports URL elicitation.
- **Interactive MCP Apps (`io.modelcontextprotocol/ui`):** Workspace Control serves **3** self-contained interactive panels (`workspace`, `approvals`, and `harness`) with strict script-hash security policies.
- **Declarative A2UI `v1.0` Cards (`io.a2ui/surfaces` & `org.a2ui/ui`):** High-signal approval and setup responses include safe, declarative JSON UI cards rendered from 15 whitelisted components—zero arbitrary HTML or scripts.
- **Background Tasks, Unified Task Center & Handoffs (`io.modelcontextprotocol/tasks`):** Slow or approval-paused calls promote automatically to background tasks (`tasks/get`, `tasks/update`, `tasks/cancel`) tracked in the **Unified AI Task Center** (`/tasks` and `/api/v1/tasks*`, with CAS `expectedVersion` cancel/resume). Pass active work between teammates or assistants via signed single-use **Handoffs** (`/handoffs/[offerId]`, `/api/v1/handoffs*`) that carry monotonic taint state and atomic `accept` / `decline` / `revoke` transitions. If a write times out and its remote status is uncertain, SmartMCP marks it `reconciliation_required` so you inspect the outcome before retrying instead of accidentally double-executing a write.
- **10-Workflow Independent Action Verification:** After high-impact writes across 10 core workflows (GitHub PR merges & issue create/update, calendar event create/update, Linear/Jira ticket transitions, page/doc creation, project task updates, deployments, and message/email sends), SmartMCP can execute a strictly read-only provider readback and record explicit outcome evidence (`verified`, `contradicted`, `pending_visibility`, `reported_unverified`, or `tainted_blocked`) rather than trusting self-reported tool replies.
- **Skills over MCP (`SEP-2640`):** Serves curated and workspace `SKILL.md` playbooks via `skills/list` and `skills/get`, automatically screened by the SmartMCP Skills Firewall.
- **Out-of-Band File Transfers (`io.modelcontextprotocol/files`):** Handles large PDFs, spreadsheets, and images (`> 256 KiB`) via single-use presigned URLs with MIME and secret scanning so binary blobs stay out of model context.
- **Async Events (`SEP-3415`):** Subscribe or poll for gateway notifications (`events/subscribe`, `events/poll`), including `smartmcp.trigger.fired` events from inbound SaaS triggers.
- **Discovery & read caching (`SEP-2549`) and routing headers (`SEP-2243`):** SmartMCP honors **`SEP-2549`** cache semantics strictly on discovery and read RPCs (opt-in read-only/idempotent execution caching keys on `hide_sensitive`) and validates **`SEP-2243`** `Mcp-Method` / `Mcp-Name` headers against the JSON-RPC body (`-32020` on mismatch).
- **Self-Correcting Validation, `X-SmartMCP-Trace-Id` (JSON & SSE) & OTel Telemetry:** Invalid tool arguments return clear hints listing missing or expected fields (and promoted Agent Muscle Memory hints when enabled). Send `X-SmartMCP-Validation-Mode: tool_result` to receive validation errors as inline tool results instead of JSON-RPC `-32602` errors. Every MCP Gateway and Workspace Control response — across **both `application/json` responses and `text/event-stream` SSE streaming responses** — emits **`X-SmartMCP-Trace-Id`** (`req_<32-hex>`, exposed in CORS headers), paired with OTel GenAI/MCP telemetry (`mcp.method.name`, `rpc.system.name = "jsonrpc"`, `error.type = "tool_error"`) and structured, customer-safe `error.data` fields (`codeKey`, `component`, `retryable`, optional `retryAfterMs`, `requestId`, `suggestedAction`) across 24 canonical failure categories.
- **UTCP 1.0 Manuals:** Export read-only REST manuals from `/mcp/{profile_slug}/utcp` (see the [UTCP Guide](./utcp.md)).

### Protocol Troubleshooting

| Error | Meaning | How to fix |
| :--- | :--- | :--- |
| **`-32020` (`HeaderMismatch`)** | The HTTP `MCP-Protocol-Version`, `Mcp-Method`, or `Mcp-Name` header does not match the JSON-RPC body. | Ensure your client sends matching protocol headers and payload metadata. |
| **`-32021` (`requiredCapabilities`)** | Tool requires a capability (such as file transfer) that the client did not advertise. | Upgrade the client or switch to a text-compatible workflow. |
| **`-32022` (`UnsupportedProtocolVersionError`)** | Client requested an unsupported MCP protocol version. | Use `2026-07-28` (or `2025-11-25` for legacy clients). |
| **`429` (`RATE_LIMIT_EXCEEDED`)** | Rate limit or quota hit. | Wait for the returned `Retry-After` header before retrying. |

## Multi-Agent Delegation (`a2a__{slug}` & `smartmcp_delegate`)

SmartMCP lets you coordinate your own remote, BYOK, local coding, or local GPU agents with **zero token resale** and **zero hosted model lock-in**.

### Profile Delegation Roles

Configure delegation roles in [Profiles](https://smartmcp.app/profiles) (`PATCH /api/v1/profiles/{profileId}`):

- **`standard`** *(Default)*: No delegation tools exposed (`maxDelegationDepth = 0`, zero extra schema tokens).
- **`orchestrator`** *(Admin-only)*: Can invoke connected agents (`a2a__{slug}`) and the 3 delegation tools (`smartmcp_delegate`, `smartmcp_delegation_status`, `smartmcp_delegation_cancel`) up to a configured hop depth (`0..5`).
- **`worker`** *(Locked subordinate)*: Cannot delegate further (`maxDelegationDepth = 0`), with narrow tool allowlists and approval rules on writes.

> Connecting an **assistant** lets a human-driven client use a profile's tools. Connecting a **worker** registers an agent that an orchestrator can consult. Sharing a profile with teammates keeps everyone's personal OAuth grants isolated and never grants delegation authority automatically.

### Four Supported Agent Adapters

1. **`a2a`** — Remote **A2A v1.0 & v0.3** agents verified via Agent Card discovery and fingerprint pinning.
2. **`openai_compat`** — **12 curated BYOK presets** (OpenAI, Anthropic, Gemini, OpenRouter, DeepSeek, Groq, Mistral, and more) plus custom HTTPS endpoints with your own keys stored in SmartMCP Vault.
3. **`bridge_acp`** — **6 local coding agents** (Claude Code, Codex, Kimi, Gemini, OpenCode, Goose) bridged over outbound HTTPS via `smartmcp-bridge agent serve --acp` with git worktree isolation and human approval forwarding.
4. **`bridge_ollama`** — Local or VPC GPU models (Ollama, LM Studio, vLLM) relayed safely over outbound HTTPS.

### Orchestration Modes & Cancellation Truth

Run `1–12` connected agents in **`swarm`** (parallel tasks), **`council`** (independent answers with optional blind Round-2 critique), or **`relay`** (sequential pipeline) mode, optionally injecting a permitted Standing Brief via `brief_topic_key`.

- **Explicit lifecycle states:** `submitted` → `accepted` → `running` → `partial` / `completed` / `failed` / `cancelled`.
- **Important cancellation boundary:** Calling `smartmcp_delegation_cancel` stops further gateway dispatch, but **requesting cancellation does not prove that a remote worker or external API stopped executing**. Always check `smartmcp_delegation_status` and inspect any external side effects before retrying a write.
- **Built-in anti-loop & safety guards:** Every delegated hop carries a signed `X-SmartMCP-Delegation` provenance header enforcing hop-depth limits, cycle detection, session taint propagation, and DLP scrubbing on prompts and returned artifacts.

```json
{
  "jsonrpc": "2.0",
  "id": 2,
  "method": "tools/call",
  "params": {
    "name": "smartmcp_delegate",
    "arguments": {
      "mode": "council",
      "blind": true,
      "rounds": 2,
      "brief_topic_key": "architecture",
      "prompt": "Review this migration for lock safety and tenant isolation gaps.",
      "agents": [
        { "slug": "claude_direct" },
        { "slug": "gemini_neon" },
        { "slug": "local_coder" }
      ]
    }
  }
}
```
