---
title: Context Budget & Token Optimization
description: Control how many tool schemas enter model context, eliminate redundant payload duplication, and measure real savings per profile.
section: Protocol
order: 6
---

# Context Budget & Token Optimization

Browsing SmartMCP's **533 catalog connectors** in [Catalog](https://smartmcp.app/catalog) costs **zero tokens** in your assistant's context window. Only the tools connected to your active profile participate in discovery, and you choose exactly how much schema and response budget each profile uses.

## Pick the Right Exposure Mode

Set an exposure mode per profile (`PATCH /api/v1/profiles/{profileId}`) or override it per connected client in [Profiles](https://smartmcp.app/profiles):

| Exposure Mode | What Your Assistant Sees | Typical Schema Load (125-tool profile) | Best For |
| :--- | :--- | :--- | :--- |
| **`native_progressive`** *(Default)* | Every verified tool connected to the profile | Full schemas (~`32,900 tok` on a large 4-server + memory profile) | Focused profiles (`<= 30` tools) needing full constrained decoding and native dialogs |
| **`hybrid`** | Top `15` tools + `2` core memory tools (if enabled) + `4` meta-tools | `21` tools · **`~4,000 tok` (`88.1%` saved)** | Teams wanting instant access to everyday tools with on-demand search for the rest |
| **`meta_surface`** | `4` compact meta-tools (`discover`, `execute`, `batch`, `context`; `5` with Code Mode) | `4` tools · **`688 tok` (`97.9%` saved)** | Large multi-server workspaces and clients with strict tool caps |

> Whenever a `native_progressive` profile exceeds **30 tools** or **8,000 schema tokens**, [Profiles](https://smartmcp.app/profiles) and [Home](https://smartmcp.app/dashboard) show a 1-click alert to switch to **Hybrid** or **Meta-surface**.

## Narrow a Profile Per Session

You can also trim a profile on the fly using query parameters—great for focused coding agents or parallel worktrees:

```bash
# Limit to one server
https://smartmcp.app/mcp/engineering?servers=crypto-com

# Limit to matching tool names
https://smartmcp.app/mcp/engineering?tools=*ticker*

# Combine server filtering, tool globs, and PII masking
https://smartmcp.app/mcp/engineering?servers=github,linear&tools=*list*,*get*&hide_sensitive=true
```

In `meta_surface` or `hybrid` mode, `smartmcp_discover` searches connected tools by plain-English intent (`full`, `compact`, or ultra-lean `names_only` mode for up to `50` tools). When a query names a provider that is not connected on the profile, discovery abstains cleanly (`unavailableProviders`, `fallbackReason: "named_provider_not_connected"`, `0` tools) instead of polluting model context with off-topic fallback schemas.

## Three-Stage Response Compaction

Large API responses pass through SmartMCP's deterministic compactor before entering your model's context:

1. **Tabular compression (Stage 1):** Uniform JSON object arrays serialize into compact tabular format, stripping repeated property names across hundreds of rows.
2. **Smart structural trimming (Stage 2):** Long prose trims cleanly on newline boundaries (keeping head + tail context), and tables cut on complete rows rather than mid-record.
3. **Token budget & encrypted overflow paging (Stage 3):** Anything above your profile's `maxResponseTokens` ceiling (default `4,000` tokens) or a client's wire-size cap is saved into encrypted temporary storage (unless HIPAA Zero-Payload Retention is active). Your assistant receives a clean link to page or slice just what it needs:

```text
smartmcp_context(action="read_artifact", uri="smartmcp://artifact/0194f1a2-7b1e-7c01-9a22-4f8c1d0e9b11", jsonpath="$.items[0:10]")
resources/read -> smartmcp://artifact/0194f1a2-7b1e-7c01-9a22-4f8c1d0e9b11?offset=0&limit=4000
```

- **No double-serialization:** Compacted and meta-surface responses avoid sending duplicate JSON copies on the wire, and large inline images/audio blobs are replaced with lightweight byte-size placeholders (`{ "omitted_binary_bytes": N, "mime_type": "..." }`) while sibling fields remain readable and scrubbed.
- **Bounded batches (`smartmcp_batch`):** Batches support `1..16` calls with an aggregate token budget (`512`–`16,000`, default `12,000`), packing the smallest results inline first and spilling overflow cleanly with clear telemetry (`batchBudgetTokens`, `spilledCallCount`, `spilledByBudgetCount`).

## Measured Heavy-Profile Benchmarks

Measured live against a 4-server + ChronoGraph Memory profile (`125` total tools, `33,503` raw schema tokens):

| Scenario | Returned Tools / Payload | Raw Tokens | Delivered Tokens | Savings | Gateway Time |
| :--- | :--- | ---: | ---: | ---: | ---: |
| `native_progressive` (`?tools=*ticker*`) | `2 / 125` tools | `33,503` | `131` | **`99.6%`** | `9 ms` |
| `meta_surface` (4 meta-tools) | `4 / 125` tools | `33,503` | `688` | **`97.9%`** | `10 ms` |
| `native_progressive` (`intent="btc ticker"`) | `5 / 125` tools | `33,503` | `591` | **`98.2%`** | `47 ms` |
| `hybrid` (top 15 + 2 memory + 4 meta) | `21 / 125` tools | `33,503` | `4,002` | **`88.1%`** | `20 ms` |
| Live `crypto-com-market` `get_tickers` | All markets JSON → compacted + spill | `97,750` | `3,978` | **`95.9%`** | `16 ms` |

## Honest Signed Net-ROI Telemetry & Adaptive Harness Studio

- **Signed Net-ROI with negative-delta honesty:** [Usage](https://smartmcp.app/analytics) and `GET /api/v1/analytics/net-roi` meter **only successful top-level tool calls** (excluding batch child rows, failed HTTP-200 tool errors, and handshakes), subtracting both `smartmcp_discover` and verification overhead tokens. Pricing conservatively values cached schema prefixes at **`$0.50 / 1M` tokens** and uncached response compaction/overhead at **`$3.00 / 1M` tokens**. Whenever gateway overhead exceeds avoided tokens, the signed breakdown preserves the **negative `netTokenDelta` and `netEstimatedUsdDelta`** (`overheadExceededSavings: true`) instead of clamping to zero.
- **Measured facts vs. opt-in time model:** Token economics (`measured_only`) stay strictly separated from any user-entered time-saved assumptions (`minutesSavedPerVerifiedAction`, `hourlyRateUsd` — both default to `0`, never inventing fabricated hours saved; opting in labels outputs explicitly as `user_assumption_estimate`).
- **Separate gateway vs. upstream timing:** Slow third-party APIs never skew your gateway latency percentiles (`p50`/`p95`/`p99`), and upstream `404`/`400` client errors are reported accurately instead of looking like gateway outages.
- **Statistically rigorous Adaptive Harness Studio (`/workbench`):** Inspect your profile's full 8-component context footprint, run out-of-band optimization suggestions, adopt tighter instructions or tool filters with 1-click rollback, and keep `smartmcp__inspect_harness` summaries compact (`< 16 KB`) when inspecting from chat. Held-out capability vs. regression evaluations compute **Wilson 95% confidence intervals** on `pass@k`, `pass^k`, and trial pass rates, apply paired exact McNemar or paired bootstrap CI tests, and return **`insufficient_evidence`** whenever paired sample sizes or confidence intervals are underpowered — never over-claiming an improvement.
