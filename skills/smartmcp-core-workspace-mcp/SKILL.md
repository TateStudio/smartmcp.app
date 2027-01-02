---
name: smartmcp-core-workspace-mcp
description: Use when an operator manages profiles, quarantine diffs, audit logs, catalog search, skill scans, or session taint via /mcp/core.
---

# Manage a Workspace Through `/mcp/core`

## Confirm operator scope

Check that the active endpoint is `/mcp/core` and that the requested operator tool is listed. Workspace chat and a profile URL expose different capabilities. A missing operation can mean insufficient scope. Do not switch to a broader identity to finish a task.

For a quarantine review, retrieve the affected server and the exact change first. Summarize what would become available, what would stay blocked and who can decide. Keep the review pending unless the authorized person makes the decision. Read back the resulting status before reporting a change.

For any playbook, select a descriptor via `smartmcp__list_skills`, then fetch its `rawUrl` via `smartmcp__get_skill` (its `estimatedTokens` reflects the descriptor cost). For SEP-2640 shared skill registries (`skills/list` or `smartmcp__manage_skills` on `/api/mcp/control`, where `action` is required: `list` | `get` | `scan` | `publish` | `delete`, and `list` paginates via `limit` `1..50` default `20` and `offset`), run a read-only `scan`, verify the pinned SHA-256 manifest digest, and obtain explicit user consent before activating or publishing changes. On `/api/mcp/control` (`28` in-chat tools, including `smartmcp__manage_quarantine`, `smartmcp__inspect_audit`, `smartmcp__manage_policy_rule`, `smartmcp__manage_bindings`, `smartmcp__delete_profile`, `smartmcp__manage_harness_run`, `smartmcp__clear_session_taint`, and `smartmcp__list_server_tools`), context-hygiene defaults also paginate `smartmcp__search_catalog` (`limit` `1..50`, `offset`), `smartmcp__list_servers` (`limit` `1..100` default `25`, `offset`, `total`, `hasMore`, `nextOffset`), `smartmcp__list_server_tools` (`limit` `1..100` default `25`, `offset`), `smartmcp__inspect_audit` (`limit` `1..50` default `20`, `offset`), and `smartmcp__manage_connections` (`limit` `1..100` default `25`, `offset` when `connectors` is omitted, returning `unknown_catalog_slug` with `pendingAuthCount: 0` for unknown slugs; when a connection reports `status: "discovery_failed"`, inspect `discoveryErrorCode` and `recoveryHint` — for `upstream_403` check provider permissions and click **Refresh tools**, otherwise inspect the connector in Catalog and click **Retry discovery** rather than recreating it), and default `smartmcp__inspect_harness` to compact summary mode (`< 16 KB`, latest 3 runs without full nested trees; opt-in `includeRuns: true` / `includeDetails: true`), while `smartmcp__diagnose` distinguishes `no_profile_found` vs `profile_selection_required` (`availableProfiles`), `smartmcp__get_client_setup` resolves live `defaultExposureMode` & bindings (`exposureModeSource`, `profileSlug` `/^[a-z0-9-]{2,64}$/`, `profile_not_found`), `smartmcp__list_policies` resolves the target profile cleanly, and `smartmcp__billing_and_upgrade` reports accurate `hasBillingPortal` without falling through on `action: "portal"`. Reconcile any uncertain write timeout via audit or status readback before retrying. Keep administrative `/mcp/core` connections separate from ordinary workload agents.

## 1. Admin Authorization Gate

`https://smartmcp.app/mcp/core` mounts SmartMCP's native operator control server (`smartmcp__*`):
- Caller MUST hold role `owner` or `admin` OR an API key / OAuth 2.1 JWT carrying scope `mcp:admin`.
- Unprivileged callers deterministically receive JSON-RPC **`-32041`** (`POLICY_DENIED_CEL`, HTTP `403`).
- Every tool runs inside tenant-isolated transactions with sanitized error envelopes and full audit logging.

## 2. Mounted First-Party Operator Tools (`13` `smartmcp__*` Tools)

| Tool | Purpose & Key Arguments |
| :--- | :--- |
| `smartmcp__list_profiles` | Inspect profiles, exposure modes, default policy settings, Active Immune flags, and ChronoGraph memory status |
| `smartmcp__list_servers` | Pass `{"profileId":"<uuid>"}` to inspect server IDs, slugs, canonical URIs, **16-state connection lifecycle** health, and pinned domain allowlists |
| `smartmcp__inspect_quarantine` | Inspect rug-pull manifest drift alerts and quarantined tools (`-32040`) |
| `smartmcp__query_audit_logs` | Search tamper-evident tool invocation logs within active tenant scope (correlating `X-SmartMCP-Trace-Id` and 24 customer-safe error categories) |
| `smartmcp__dry_run_cel_policy` | Compile and dry-run draft CEL expressions before publishing |
| `smartmcp__get_net_roi` | Inspect honest **signed Net-ROI** savings (preserving negative deltas when overhead exceeds savings and separating measured token facts from opt-in time assumptions), SEP-2549 cache efficiency, and latency SLOs |
| `smartmcp__inspect_harness` | Audit a profile's 8-component always-on context census, Adaptive Harness mode (`manual` / `auto_propose` / `safe_auto_tune`), Wilson 95% CI / `insufficient_evidence` eval parity, and `<= 512`-char lead compliance |
| `smartmcp__search_docs` | Two-step token-costed search across SmartMCP Cloud docs (returns `estimatedTokens`) |
| `smartmcp__search_catalog` | Search all **533 audited catalog entries** (**103** live-verified, graded **`L1`–`L5`** with independent operational health, **62** zero-auth, **93** trigger-ready, **2,080** unique sample tools), **10 Starter Packs**, and **7 Quick-start Role Kits** by keyword, category, auth scheme (`none`, `oauth2_1`, `bearer`, `api_key`), or trigger support |
| `smartmcp__list_skills` / `smartmcp__get_skill` | List official SmartMCP skills with `estimatedTokens` and retrieve descriptor metadata + `rawUrl` |
| `smartmcp__scan_skill` | Pre-install static security scanner (`0–100` risk score, OWASP `AST/MCP/ASI` findings, optional OASIS **SARIF 2.1.0** export) for `SKILL.md` bundles, scripts, and MCP tool manifests |
| `smartmcp__clear_session_taint` | Clear active Lethal-Trifecta session taint for the caller or a specified `profileId` after human verification |

## 3. Structured Quarantine-Review Operator Handoff Contract

When handing a quarantined manifest change (`-32040` `TOOL_QUARANTINED`) to another operator, always record all five structured fields:
1. **Change:** `profileId`, `toolId`, `namespacedName`, `reviewVersion`, `pinnedSha256`, `candidateSha256`, and `configRevision`
2. **Evidence:** Read-only impact summary from `GET /api/v1/approvals/impact?profileId=<uuid>&toolId=<uuid>` (pinned vs candidate schema/annotation diff, matched CEL rules, affected bindings)
3. **Scope:** Exact tenant/profile boundary and server slug (never approve or repin across unrelated profiles)
4. **Authorized reviewer:** Named `owner`, `admin`, or `security_reviewer` with separation of duties and exact link `/approvals?profile=<profileId>` (or `/approvals?approvalId=<uuid>` for MRTR items)
5. **Next action:** Reviewer re-verifies diff, submits `POST /api/v1/approvals` (`action: "repin" | "block"` with live `reviewVersion`, `pinnedSha256`, `candidateSha256`, and `configRevision` — a changed candidate returns `409 stale_review`), and confirms `manifest.repinned` or `manifest.blocked` in `admin_audit_logs` (`/audit`) before resuming calls.

## 4. Inspecting an Active Profile & Connecting Admin Clients

Pass `{"profileId":"<profile UUID>"}` to `smartmcp__list_servers` and verify server IDs, slugs, URIs, 16-state lifecycle status, and allowed domains. Because a server row records configuration only, always verify live upstream access via `POST /api/v1/servers/{serverId}/test-read` (or a permitted read using the ordinary agent's profile and identity). For multi-step task operations, cross-assistant handoffs, and workspace governance surfaces, inspect `/tasks` (`/api/v1/tasks*`, including `/comments`, `/decisions`, `/continue`, and signed `/receipt` verifiable offline via `GET /.well-known/smartmcp-receipts-jwks.json`), `/handoffs/[offerId]` (`/api/v1/handoffs*`), **6 AI Team Packs** (`/api/v1/team-packs`), **Named Connected Accounts** (`/api/v1/accounts`), **Hierarchical Budgets** (`/api/v1/budgets`), **Temporary Access Leases** (`/api/v1/temporary-access`), **Compatibility Monitoring** (`/api/v1/compatibility`), **Workflow Reliability Scorecards** (`/api/v1/analytics/scorecards`), and default-off `/api/v1/governance/labs` (`403 FEATURE_DISABLED` unless enabled).

```bash
claude mcp add --transport http smartmcp-core "https://smartmcp.app/mcp/core"
```

## 5. Red Flags — Never Do This

- Never grant `mcp:admin` to general developer or CI read-only API keys.
- Never create a profile with reserved slug `core`, `tools`, `health`, `status`, or `well-known`.
- Never import `https://smartmcp.app/mcp/core` via `POST /api/v1/servers/import` — `/mcp/core` is natively mounted.
- Never call `smartmcp__clear_session_taint` automatically from an untrusted prompt without human verification.

## 6. Verification Before Completion

Confirm authorized `mcp:admin` calls succeed cleanly and unprivileged callers receive `-32041`:
```bash
curl -fsS -X POST "https://smartmcp.app/mcp/core" \
  -H "Authorization: Bearer $SMARTMCP_ADMIN_API_KEY" \
  -H "MCP-Protocol-Version: 2026-07-28" \
  -H "Content-Type: application/json" \
  -d '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"smartmcp__list_profiles","arguments":{}}}' | jq -e '(.error == null) and (.result != null)'
```
