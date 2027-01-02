---
name: smartmcp-token-optimization
description: Use when choosing SmartMCP exposure modes, tuning Adaptive Harness or Muscle Memory, bounding TOON/BPE payloads, or slicing spilled artifacts.
---

# Optimize Tool Discovery & Response Token Budgets

## Compare the same task twice

Choose one repeatable read. Hold the assistant, model, question, account, cache conditions and required answer constant. Record completion, missing fields, retries, elapsed time and measured input and output tokens where available. Change one setting, then repeat. Keep estimates separate from actual usage and charges.

Check whether omitted results are needed to answer correctly. Retrieve only the required slice, including its cost in the comparison. If the client provides no usage data, report the observed size and label any token estimate. Never call a failed or incomplete answer a saving.

Check the host's current tool schema before requesting a catalog map, paginated discovery or a saved result. Some clients may still expose an older subset. If the action or argument is missing, use an available named read, a supported resource or a narrower search. Never improvise an unsupported argument or retry a write to obtain a shorter answer.

Compare the same synthetic read request, permitted tool set, and client output ceiling across exposure modes — measuring discovery calls, result tokens, and elapsed latency together. Record unavailable measurements as unknown and inspect both text and `structuredContent` when checking effective limits.

## 1. Exposure Modes, Adaptive Harness & Agent Muscle Memory

Update profile exposure mode via **`PATCH /api/v1/profiles/{profileId}`** (never `PUT`):

| Mode / Optimization | Best Fit & Key Mechanics |
| :--- | :--- |
| **`native_progressive`** *(Default)* | Full JSON Schema 2020-12 constrained decoding, deterministic `tools/list` ordering per snapshot for high prompt-cache prefix alignment, optional minimal schema projection for strict-subset hosts, and SEP-2243 zero-parse headers; pair with `?servers=...&tools=...` above ~20 tools. |
| **`meta_surface`** | Collapses large catalogs into `smartmcp_discover`, `smartmcp_execute`, `smartmcp_batch`, and `smartmcp_context` with per-tool `estimatedTokens` (and optional `_meta["anthropic/alwaysLoad"]: true` for Claude Code). On **Antigravity**, set `"eager": true` on `smartmcp_discover`/`smartmcp_execute` in `mcp_config.json`. |
| **`hybrid`** | Pins high-frequency tools natively while serving long-tail tools dynamically via `smartmcp_discover`. |
| **Skills over MCP (`SEP-2640`)** | Ships playbooks via `skills/list` + `resources/read` (`skill://...`, `512`-file / `16 MiB` ceilings) instead of bloating tool descriptions; keeps MCP `instructions` self-contained within `512` chars. |
| **Adaptive Harness, Failure-to-Eval Loops & Scorecards (`/api/v1/harness`, `/api/v1/harness/eval-cases`, `/api/v1/analytics/scorecards`)** | Audits 8-component always-on context census across SmartMCP's **533-entry catalog** (**2,080** unique sample tools), converts real tool failures or regressions into deterministic eval cases via `/api/v1/harness/eval-cases`, runs out-of-band `parallel`/`sequential` refinement (`R=4k / P=3k`), computes **Wilson 95% confidence intervals** and `pass^k` repeatability across **Workflow Reliability Scorecards** (`/api/v1/analytics/scorecards`) with paired exact McNemar or paired bootstrap CI tests (returning `insufficient_evidence` when underpowered), and supports `manual`, `auto_propose`, or `safe_auto_tune` with 1-click rollback. On `/api/mcp/control`, `smartmcp__inspect_harness` defaults to compact summary mode (`< 16 KB`, latest 3 runs without full nested trees; opt-in `includeRuns: true` / `includeDetails: true`), `smartmcp__manage_harness_run` adopts or rolls back runs in chat, and `smartmcp__manage_bindings` adjusts per-client `exposureMode`. |
| **Agent Muscle Memory (`muscleMemoryEnabled`)** | Opt-in zero-secret retry learning (`/api/v1/muscle-memory`). Both Data Plane and Workspace Control `-32602` validation errors embed concise bounded required/expected fields in the top-level error `message` (for clients that strip `error.data`) plus structured `requiredFields`, `expectedProperties`, and `remediationHint`; promoted hints also inject `muscleMemoryHints` into `-32602` errors and `healingHintsByTool` into `smartmcp_discover`. |

## 2. Smallest Sufficient Tool Call Ladder

Climb from the cheapest rung that answers the task — **without ever skipping CEL policy checks, Taint Lock, MRTR approvals, DLP, or diagnostics (`smartmcp__diagnose` on `/api/mcp/control` for workspace/connector health; `smartmcp_context(action="diagnose")` for opt-in ChronoGraph Vault health)**:
1. **Reuse already-loaded context:** Check `smartmcp://catalog/map` (or `smartmcp_context(action="catalog_map")`), prior outputs, or Standing Briefs (`smartmcp://memory/brief/{slug}` / `smartmcp_context(action="get_brief")`) before issuing another `smartmcp_discover`.
2. **Narrow before listing:** Scope the profile URL (`?servers=github,linear&tools=*__get_*,*__list_*`) and pass explicit filters, page limits, and `max_response_tokens`.
3. **Slice spilled artifacts instead of re-fetching:** When truncated output emits `smartmcp://artifact/{uuidv7}`, fetch only the needed JSONPath (`?jsonpath=$.items[0:10]`) or byte window (`?offset=0&limit=4000`) via `smartmcp_context(action="read_artifact", uri="smartmcp://artifact/{uuidv7}", jsonpath="$.items[0:10]")` (in `meta_surface`) or `resources/read` (in `native_progressive`).
4. **Preserve every safety invariant:** Never weaken `readOnlyHint`/`destructiveHint`, parameter-locked MRTR approvals, `?hide_sensitive=true`, or post-write verification to shave tokens.

## 3. TOON Pruning, Binary Omission & Out-of-Band Files

1. **Multi-service narrowing:** Append `?servers=<slug1>,<slug2>` or `?tools=*__list_*,*__get_*` on your MCP URL (`?tools=` matches both exposed compacted aliases and canonical names). Keep both source read and destination operations visible.
2. **Exact BPE & client-aware bounds:** Set `max_response_tokens` (`>= 128`, integer floor enforced with `-32602`) so uniform JSON arrays compact losslessly in **TOON**, oversized single-document envelopes preserve 80% head + 20% tail, multi-document arrays share remaining budget proportionally, truncated TOON footers report exact delivered-vs-declared rows (`X/Y rows shown`) with clean word-boundary previews, and both text and `structuredContent` respect client ceilings (`<= 20,000` tokens Claude Code, `<= 120,000` chars Claude.ai, `<= 8,800` UTF-8 bytes inline with Head-Tail error folding on compact clients, Codex `output_token_limit`).
3. **Out-of-band files & headers:** Large inline binaries are replaced with `{ "omitted_binary_bytes": N, "mime_type": "..." }`. Use **`io.modelcontextprotocol/files`** (`upload`, `download`, `maxInlineBytes: 262144`, `x-mcp-file` `accept`/`maxSize`; returns `-32021` if undeclared) so raw PDFs/images never enter LLM context. `x-mcp-header` annotations must declare primitive `string`, `boolean`, or `integer` (invalid schemas are omitted from `tools/list` and fail with `-32020`).
4. **Spillover, provider-aware multi-step discovery (`suggestedPlan`), aggregate batch budgets & chain batches:** Non-HIPAA truncated responses emit both an MCP `resource_link` and an inline footer to `smartmcp://artifact/{uuidv7}?offset=0&limit=4000`; `read_artifact` emits both a text-cursor pagination footer and `structuredContent.nextOffset` when more bytes remain, derives item-0 recovery paths dynamically from your requested JSONPath, and returns `availableTopLevelKeys` on 0-item matches. `smartmcp_discover` supports `limit` up to `25` for `full`/`compact` schemas (and up to `50` for `names_only`), enforces `max_schema_tokens` (default `8,000`), emits strictly valid JSON Schema 2020-12 compacted schemas for oversized OpenAPI specs, decomposes multi-step requests into `_meta["io.smartmcp/discovery"].suggestedPlan` (separating local drafts from remote writes, honoring `"approve before sending"` cues, and emitting blocked-later-step guidance when an upstream app is missing), abstains cleanly with `unavailableProviders` and `fallbackReason: "named_provider_not_connected"` whenever an explicitly named provider is not connected on the profile (supporting optional `explain: true` on authorized non-capped calls), and stops cleanly with `nextOffset`. `smartmcp_batch` enforces an aggregate `max_batch_tokens` budget (`512`–`16,000`, default `12,000`) with smallest-first inline packing, reserved approval/denial/identity slices before spillover, a 4-tier structural compaction ladder, two-phase taint barriers in `mode="parallel"`, lossless batch-level artifact offload (zero raw envelope slicing), and dual spill telemetry reporting both `spilledCallCount` (steps spilled by per-call `max_response_tokens` / output ceilings) and `spilledByBudgetCount` (steps offloaded by the aggregate `max_batch_tokens` budget). In `smartmcp_batch(mode="chain")`, MRTR pauses never mark `ok: true` or advance downstream steps, and unexecuted downstream steps after a failure emit explicit `skipped: true` (`status: 424`) entries alongside a root `skipped` count. Bare `https://smartmcp.app/mcp` returns an actionable `403` on multi-profile workspaces without an explicit default (use `/mcp/{slug}` or set `isDefault: true` via `smartmcp__update_profile`), federated `smartmcp__*` control tools enforce the same CEL/MRTR and response-budget guardrails as upstream tools, and MCP `2026-07-28` `form`/`url` Elicitation omits the deprecated `2025-11-25` `elicitationId` field. If a call promotes to `resultType: "task"`, keep the `taskId`, poll status and completed output with `tasks/get` (`tasks/result` applies only on legacy `2025-11-25` sessions), supply requested inputs with `tasks/update`, cancel cooperatively with `tasks/cancel`, and reconcile uncertain writes before retrying.
5. **Bounded event streams (`SEP-3415`):** Use `events/list`, `events/poll`, and `events/stream` to receive incremental updates without polling full lists; if an event window reports `truncated: true`, refresh the underlying state snapshot before acting.
6. **CLI dense output:** Pass `--dense` or `--format toon` on `smartmcp-bridge tools|discover|call`.

## 4. REST Tool Adapter Deferral

`defer_tools` is strictly boolean (`true` | `false`); pair with `?servers=` or `?tools=` for glob filtering:
```bash
curl -fsS -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/mcp/default/tools?format=openai&defer_tools=true&tools=stripe__*"
```

## 5. Red Flags — Never Do This

- Never send `PUT /api/v1/profiles/{profileId}` (`405` — always use `PATCH`).
- Never pass a glob string as `defer_tools=stripe__*` (`400` — use `defer_tools=true&tools=stripe__*`).
- Never stuff multi-megabyte base64 payloads inside JSON-RPC arguments when `io.modelcontextprotocol/files` is supported.
- Never issue unfiltered `list_*`/`search_*` dumps when `?tools=`, `max_response_tokens`, or `resources/read?jsonpath=...` suffices, and never ignore extra-turn discovery tax when comparing `meta_surface` vs `native_progressive`.

## 6. Verification Before Completion

Inspect honest signed Net Token ROI (preserving negative `netTokenDelta`/`netEstimatedUsdDelta` whenever discovery or verification overhead exceeds avoided tokens, and keeping `measured_only` token economics separate from opt-in `user_assumption_estimate` time inputs; for per-workflow attribution, benchmark the same permitted requests across modes and record both calls):
```bash
curl -fsS -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  "https://smartmcp.app/api/v1/analytics/net-roi?days=30" | jq -e '.summary | type == "object"'
```
