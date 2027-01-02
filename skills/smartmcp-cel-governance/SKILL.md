---
name: smartmcp-cel-governance
description: Use when writing or previewing CEL rules, enabling Taint Lock or Advisory AI Jury, reviewing quarantined tools, or handling human MRTR writes.
---

# CEL Policy Governance, Active Immune System & 3-Tier Approvals

## Preview before changing access

Keep policy changes and approvals under direct human control. Never resolve an approval in the background. State the requested effect, profile, actor and action. Preview a permitted read, a change requiring review and a denied case against the same proposed rule. Keep the previous rule available for recovery.

A preview cannot enforce a decision. Compare the active rule after an authorized save. If an amount, recipient or account changes during review, discard the old decision and request a fresh review. Advice from another agent cannot substitute for approval.

For a saved rule, preview two otherwise identical synthetic requests on either side of its boundary using the exact profile, canonical tool name, and client binding. A worker error means the decision is unknown. If an approved amount, recipient, or target changes, request a fresh review for the edited operation.

## 1. Zero-Trust Policy Effects, 3-Tier Tool Classification & Canonical Error Codes

Every `tools/call` across **`native_progressive`**, **`meta_surface`**, **`hybrid`**, federated `smartmcp__*` control tools on `/mcp`, `/mcp/core`, and REST `/tools/{name}/call` passes SmartMCP's compiled CEL engine, MRTR approval gate, and response-budget enforcement under structural row-level tenant isolation. Every exposed tool carries mandatory `annotations.{title, readOnlyHint, destructiveHint}` and a 3-tier classification:

| Tier | Semantics | Approval Rule |
| :--- | :--- | :--- |
| **Read** (`readOnlyHint: true`) | Retrieves data without mutating state or permissions | Governed by CEL; invoking any tool (even `readOnlyHint: true`) requires `mcp:tools:call` (or `mcp:tools`) — `mcp:tools:read` permits discovery/schema inspection only (`tools/list`, `smartmcp_discover`, `GET /mcp/{slug}/tools`) |
| **Write** (non-sensitive) | Creates or updates reversible workspace state | Governed by CEL policies |
| **Sensitive Write** (`sensitive_write` / `destructiveHint: true`) | Irreversible, financial, command/shell execution, file-overwrite, external-send, or privilege-changing actions (including compacted tool aliases and high-impact Workspace Control mutators) | **Automatically pauses for parameter-locked MRTR approval when no explicit `allow` CEL rule matches** — consistently across live execution and `smartmcp__manage_policy_rule(action="preview")` / `POST /api/v1/policies/preview` — and is **never eligible for `Always Allow`**; requires fresh per-invocation approval |

Workspace Control governance MRTR unconditionally gates `smartmcp__update_profile` under human approval (protecting `instructionsLead`, `instructionsExtended`, response ceilings, exposure modes, and security settings equally) and also covers `smartmcp__connect_server`, `smartmcp__manage_skills` (`publish` and `delete`), and `smartmcp__manage_triggers` (`enable`, `resume`, `create`, `update`, and `delete`) whenever no explicit `allow` CEL rule matches. **Pre-MRTR parameter validation** checks required and conditional arguments before creating any MRTR approval request on both `/mcp` and `/api/mcp/control`, rejecting malformed calls with `400` / `-32602` instead of queuing invalid requests for human review.

Rules evaluate in descending priority order:
- `deny` -> JSON-RPC **`-32041`** (`POLICY_DENIED_CEL`, HTTP `403`, non-retryable)
- `require_mrtr_approval` -> pauses before upstream egress with `approvalRequired: true`, `mrtrStatus: "input_required"`, and a plain-text 1-click approval URL (emitting strict MCP `2026-07-28` `form`/`url` `elicitation` without deprecated `2025-11-25` `elicitationId`, and `resultType: "input_required"` + `inputRequests` when the host advertises elicitation in `clientCapabilities`, or MCP Tasks via `tasks/update` `inputResponses`), binding single-use `Allow Once` HMAC `requestState` to **`sha256(canonical_args)`** (mutating any argument invalidates approval)
- `allow` -> permits upstream egress dispatch

When an approval-gated or long-running call promotes to an MCP Task (`resultType: "task"`), keep the `taskId`, poll status and embedded outputs with `tasks/get` (which returns `DetailedTask` with `result`, `inputRequests`, or structured JSON-RPC error directly on MCP `2026-07-28`; `tasks/result` and `tasks/list` apply only on legacy `2025-11-25` sessions), submit requested elicitation inputs with `tasks/update` (`inputResponses`), and cancel cooperatively with `tasks/cancel`. A `sensitive_write` action cannot receive standing approval (`Always Allow`), concurrent cross-profile writes to the same resource return uniform opaque `RESOURCE_BUSY` with `Retry-After`, and any uncertain write timeout must be reconciled via status or readback before retrying.

Canonical SmartMCP error codes (`SMARTMCP_ERROR_CODES`):
`-32040` `TOOL_QUARANTINED` (`409`) · `-32041` `POLICY_DENIED_CEL` (`403`) · `-32042` `EGRESS_BLOCKED_SSRF` (`403`) · `-32043` `SANDBOX_QUOTA_EXCEEDED` (`429`) · `-32044` `SANDBOX_STATE_RESET` (`503`) · `-32045` `MEMORY_CLEARANCE_DENIED` (`403`) · `-32046` `MEMORY_DISABLED` (`403`) · `-32047` `PROMPT_INJECTION_BLOCKED` (`403`) · `-32048` `RATE_LIMIT_EXCEEDED` / `BUDGET_LIMIT_EXCEEDED` (`429`) · `-32049` `CIRCUIT_BREAKER_OPEN` (`503`) · `-32050` `RESOURCE_BUSY` (`409`) · `-32020` `INVALID_HEADER_SCHEMA` · `-32021` `REQUIRED_CAPABILITIES`. Gateway and Workspace Control errors also emit `X-SmartMCP-Trace-Id` plus customer-safe 24-category diagnostics (`codeKey`, `component`, `retryable`, optional `retryAfterMs`, `requestId`, `suggestedAction`).

## 2. Active Immune System: Pre-Install Scanner, Runtime Taint Lock & Optional Advisory AI Jury

- **Pre-Install Skill & Tool Security Scanner (`SEP-2640`, `smartmcp-bridge scan`, `POST /api/v1/skills/scan`, `smartmcp__manage_skills(action="scan")` on `/mcp` & `/api/mcp/control` with multi-file `files` support, and `/mcp/core` operator tool `smartmcp__scan_skill`):** Pins SHA-256 skill file manifests (quarantining silent drift like tool rug-pulls) and scores every file in `< 5 ms` (`0–100` risk score: `safe`, `caution`, `high_risk`, `blocked`) mapped to OWASP `AST01–AST05`, `MCP01–MCP06`, and `ASI01–ASI06` with **OASIS SARIF 2.1.0** export across polyglot fenced and bundled scripts (Python, Node.js, PowerShell, Bash, Ruby, Go, PHP, Lua, and AWK), all HTML comments, active HTML/Markdown URI filtering and quote-aware HTML image attribute placeholder scanning, accurate `strippedUnicodeCount` reporting (including stripped zero-width space and invisible joiner characters alongside BiDi overrides and tag-block smuggling), expanded natural-language prompt-override detection, YAML block-scalar anchors, offline encoded PowerShell scriptblocks, `curl` config/upload/stdin exfiltration, `xargs`/`busybox`/`awk` pipe wrappers, shell inline command-substitution word splits, Perl hex `pack` payloads, identity/memory tampering, MCP tool poisoning, credential harvesting, cloud metadata SSRF (including 6to4 metadata addresses) and DNS-over-HTTPS exfiltration, unpinned supply-chain installs, unsafe shell patterns, and bundled script secret-to-network taint flow — paired with runtime prompt-injection protection for flagged download-to-shell commands.
- **Adaptive Harness Instruction Hygiene:** Rejects C0 control characters (including NUL and ANSI escape sequences) and deprecated invisible format controls across profile instructions (`instructionsLead`, `instructionsExtended`) and Adaptive Harness optimization outputs before persistence or prompt assembly.
- **Runtime "Lethal Trifecta" Taint Lock (`taintLockEnabled = false` default) & Security-Posture RBAC:** Opt-in per profile (`PATCH /api/v1/profiles/{profileId}`). When a session reads untrusted external content or triggers response DLP, SmartMCP sets `ctx.session_tainted == true` and `ctx.taint_source_tool` (persisting monotonic taint durably across tasks, delegation runs, and single-use handoff offers, and enforcing two-phase taint barriers inside parallel batches) and auto-escalates mutating/outbound calls to human MRTR approval until cleared via `smartmcp__clear_session_taint` or `POST /api/v1/profiles/{profileId}/taint/clear`. Outbound tool arguments also run secret DLP scanning before upstream egress. Workspace `owner`/`admin` RBAC is enforced on `codeModeEnabled` across **both** profile creation (`POST /api/v1/profiles`, `smartmcp__create_profile`) and updates (alongside `taintLockEnabled`, `dpopRequired`, `allowUntrustedMemory`, and `maxMemorySensitivity`), paired with fail-closed `Secure` SSO state cookies and production loopback origin guards.
- **Optional Advisory AI Jury (`aiJuryEnabled = false` default — Human Always Approves):** Profiles may optionally select up to 3 verified connected agents (`aiJuryAgentSlugs`) to run an asynchronous background safety check on pending MRTR approvals, wrapping evidence inside escaped `<smartmcp_evidence>` XML fences screened against prompt injection and displaying a **`0–100%` Safety Check score**, consensus (`safe` / `split` / `flagged`), and 1-line per-juror findings on `/approvals`. **Hard architectural law:** the AI Jury is strictly advisory and NEVER approves, denies, or executes any tool.
- **Anti-SSRF Connect Guard & 4-Way Client Secret Guard:** In Workspace Control, `smartmcp__connect_server` enforces fail-closed HTTPS + anti-SSRF validation (sync URL/IP checks, empty-userinfo `@` rejection, DNS resolution, and mid-probe DNS-rebinding rejection returning `ssrf_blocked` without persisting or emitting connect cards). Locally, all 4 SmartMCP client hook runtimes (`secret-guard.mjs`, OpenCode, Pi, and Hermes Python) block high-confidence provider secrets (`sk_live_`, `ghp_`, `github_pat_`, `AKIA`/`ASIA`, `smcp_`, `lin_api_`, `re_`, `cfut_`/`cfat_`, Twilio `SK`, `xox*`, `AIza`, `sk-proj-`, `npm_`, `pypi-`, `sntrys_`) and PEM private keys across **all** filenames — with JSON Unicode escape normalization in config writes, combined CLI decode flags and full PowerShell encoded-command flag prefixes, tightened Base64/zlib/gzip heuristics plus bounded double-Base64 and raw-deflate scanning with leading-delimiter alignment recovery, extra CLI inline secret flag guards (`docker login`, `wget`, `npm`, `kubectl`), YAML block-scalar secret guards, full Hermes Python obfuscation-folding parity (same-line implicit string joining, PowerShell format and character casts, and JavaScript template literals), `$`-prefixed template-literal handling, zero-false-positive read-only shell command handling, adjacent-quote folds, double-escaped `\uXXXX`/`\n` streaming chunk scans beyond 512 KB, and deeply nested payload tracking — while scoping generic case-insensitive `Bearer`, `API_KEY`, `.netrc`, and `.git-credentials` checks to config files (`.env*`, `mcp*.json`, `*.jsonc`, `.dev.vars`, `wrangler.toml`/`.jsonc`, `secrets.yaml`, `*.tfvars`, `.git-credentials`).
- **Multi-Agent Governance, Shared Mounts & Coordination Console (`/approvals`, `/team`, `/profiles`):**
  - **API-key governance parity:** Service API keys (`POST` / `PATCH /api/v1/api-keys` or `/team`) support OAuth client-binding parity (`clientBindingId`), per-key rate and concurrency budgets (`rpmLimit`, `monthlyQuota`, `maxConcurrentRequests`), actor-isolated memory (`isolateMemoryByActor`, enforcing MCP gateway `/mcp/{slug}` access so per-actor isolation cannot be bypassed via REST), and admin-governed memory clearances (`maxMemorySensitivity`, `allowUntrustedMemory`).
  - **Shared tenant connector mounts:** Share an existing connected server across additional agent profiles via `/api/v1/mounts` (or `/profiles`) with optional `readOnlyOverride: true`, `aliasSlug`, and `allowedToolPatterns` glob allowlists instead of duplicating credentials across profiles.
  - **Public coordination APIs, 10-workflow verification & default-off Governance Labs:** Manage unified tasks in `/tasks` (`GET /api/v1/tasks`, `GET /api/v1/tasks/{taskId}`, `POST /api/v1/tasks/{taskId}/{cancel,resume}` with optimistic CAS `expectedVersion` and creator/reviewer ownership), single-use handoffs (`GET`/`POST /api/v1/handoffs` emitting `/handoffs/{offerId}` `protectedUrl`, and `GET`/`POST /api/v1/handoffs/{offerId}` with `action: "accept" | "decline" | "revoke"` preserving taint), DAG plans (`/api/v1/plans*`), **10-workflow independent read-only action verification** (`/api/v1/verifications` covering GitHub PR merges & issue create/update, calendar events, Linear/Jira tickets, pages/docs, project tasks, deployments, and message/email receipts with `verified`, `contradicted`, `pending_visibility`, `reported_unverified`, or `tainted_blocked` outcomes — blocking self-verification and service-key self-attestation), and human-only uncertain write reconciliation (`/api/v1/write-operations*` for `owner`/`admin`). Five opt-in **Governance Labs** (`/api/v1/governance/labs`: Autopilot, read-only Replay with `externalWritesExecuted: 0`, Intelligence review, Marketplace Skills Firewall gate, and caller-scoped Digital Twin) ship disabled by default (`403 FEATURE_DISABLED`).
  - **Visual Field-Level Permissions & Zero-Write Policy Impact Simulation (`/api/v1/policies`, `/api/v1/policies/simulate-impact`):** Compile structured capability and field matrices (`allow` / `ask` / `block`, `max_number`/`min_number`, `allowed_domains`, and fail-closed `requireCleanTaint`) into authoritative CEL rules and lenses. Posture-weakening edits (relaxing or deleting `deny`/`require_mrtr_approval` rules or allowing sensitive-write patterns) are locked to human workspace admins (`403 POLICY_WEAKENING_BLOCKED` for service API keys), and proposed rules can be replayed safely against historical traffic via `/api/v1/policies/simulate-impact` with zero external writes.
  - **Temporary Access Leases, Hierarchical Budgets, Compatibility Monitoring, Named Account Isolation & Offline Receipt Verification:** Issue expiring, call-limited tool/resource leases via `/api/v1/temporary-access` (passed on calls via `_meta["io.smartmcp/temporaryLeaseId"]`; write or non-human leases start awaiting approval); enforce daily workspace/profile/workflow/principal limits via `/api/v1/budgets` (`429` / `-32048` `BUDGET_LIMIT_EXCEEDED`); monitor breaking or permission-broadening upstream schema drift via `/api/v1/compatibility`; isolate multiple personal accounts per provider via `/api/v1/accounts` with zero silent fallback (`ACCOUNT_SELECTION_REQUIRED` / `PINNED_ACCOUNT_UNAVAILABLE`); and verify signed task/action Execution Receipts (`/api/v1/tasks/{taskId}/receipt`, `/api/v1/governance/receipts`) completely offline against `GET /.well-known/smartmcp-receipts-jwks.json` (Ed25519 JWKS).

## 3. Verified CEL Variable Context

`celCondition` exposes strictly two read-only namespaces:
- **`args` (map):** validated JSON arguments (`args.amount`, `args.sql`, `args.base`, `args.url`, etc.)
- **`ctx` (map):**
  - Identity & target: `ctx.tool_name`, `ctx.server_slug`, `ctx.proof_bound` (`bool` DPoP/proof-bound), `ctx.tenant_id`, `ctx.profile_id`, `ctx.client_binding_id`, `ctx.user_sub`, `ctx.user_role` (`owner` | `admin` | `security_reviewer` | `developer` | `viewer`), `ctx.client_name`, `ctx.exposure_mode`, `ctx.sensitivity`, `ctx.scopes`
  - Multiplayer surface: `ctx.surface` (`local` | `cloud` | `shared_channel` | `api`), `ctx.surface_pinned` (`bool`), `ctx.acting_user_sub`, `ctx.is_shared_surface` (`bool`)
  - Delegation & Active Immune: `ctx.hop_depth` (`0..5`), `ctx.origin_agent`, `ctx.act_chain`, `ctx.run_id`, `ctx.delegation_tainted` (`bool`), `ctx.session_tainted` (`bool`), `ctx.taint_source_tool` (`string`)

Verified example rules:
```text
# Gate financial refunds above 500 or non-proof-bound callers behind parameter-locked MRTR
args.amount > 500 || !ctx.proof_bound

# Block destructive deletes on cloud or shared multiplayer channels
ctx.is_shared_surface && ctx.tool_name.endsWith("__delete")

# Route multiplayer shared-channel mutations to the steering teammate for private MRTR sign-off
ctx.is_shared_surface && ctx.acting_user_sub != ctx.user_sub

# Restrict destructive operations to workspace owners/admins
ctx.user_role != "owner" && ctx.user_role != "admin"

# Reporting prefix guard (pair with read-only DB credentials)
!args.sql.startsWith("SELECT ")

# Require human approval before SmartMCP Desktop UI mutations
ctx.tool_name != "smartmcp_desktop__snapshot" && ctx.tool_name != "smartmcp_desktop__read"

# Pause outbound sends whenever the session read untrusted external content (Lethal Trifecta Taint Lock)
ctx.session_tainted && (ctx.tool_name.contains("send") || ctx.tool_name.contains("post"))

# Block billing writes tainted by web scraping until a human clears session taint
ctx.session_tainted && ctx.taint_source_tool.startsWith("brightdata__")
```

## 4. Dry-Run Validation & Structured Quarantine Handoff

For cross-service read→write workflows, preview each operation separately with the canonical tool name (or compacted tool alias) and real client binding, and test both the proposed destination and an altered destination. `POST /api/v1/policies/preview` and `smartmcp__manage_policy_rule(action="preview")` mirror live `sensitive_write` auto-MRTR escalation (including command/shell execution tools, file-overwrite descriptions, and compacted tool aliases) as well as Workspace Control governance MRTR escalation (unconditional `smartmcp__update_profile` gating alongside `smartmcp__connect_server`, `smartmcp__manage_skills` `publish`/`delete`, and `smartmcp__manage_triggers` `enable`/`resume`/`create`/`update`/`delete`), evaluating `args.*` and caller context (`ctx.user_role`, `ctx.proof_bound`, `ctx.tenant_id`, `ctx.profile_id`, `ctx.client_binding_id`); verify rules that also depend on runtime `ctx.scopes`, `ctx.exposure_mode`, or delegation context against the live gateway. Share direct MRTR links as `/approvals?approvalId=<uuid>`.

```bash
curl -fsS -X POST -H "Authorization: Bearer $SMARTMCP_API_KEY" \
  -H "Content-Type: application/json" \
  -d '{
    "profileId": "0195a1b2-0000-7000-8000-000000000001",
    "clientBindingId": "0195a1b2-0000-7000-8000-000000000002",
    "tool": "stripe__create_refund",
    "args": { "amount": 1200 }
  }' \
  "https://smartmcp.app/api/v1/policies/preview"
```

When handing off a `-32040` `TOOL_QUARANTINED` manifest change to a reviewer, include all five fields:
1. **Change:** `profileId`, `toolId`, `namespacedName`, `reviewVersion`, `pinnedSha256`, `candidateSha256`, and `configRevision`
2. **Evidence:** `GET /api/v1/approvals/impact?profileId=<uuid>&toolId=<uuid>` output (schema/annotation diffs and rule impact)
3. **Scope:** Exact tenant and profile boundary (`/approvals?profile=<profileId>`)
4. **Authorized reviewer:** Distinct `owner`, `admin`, or `security_reviewer`
5. **Next action:** Reviewer verifies diff, executes `POST /api/v1/approvals` (`repin` or `block` matching current `reviewVersion` and `configRevision`), and confirms `manifest.repinned` / `manifest.blocked` in `admin_audit_logs` (`/audit`).

## 5. Red Flags — Never Do This

- Never reference non-existent CEL variables (`req.method`, `tool`, `tool.name`, `caller.role`, `profile.sensitivity_max`) or invalid role `member` — use `ctx.tool_name`, `ctx.proof_bound`, `ctx.user_role`, and `args.*`.
- Never mark mutating or external-send tools with `readOnlyHint: true` or attempt to set `sensitive_write` tools to `Always Allow`.
- Never reuse an `Allow Once` token after modifying arguments (rejected via `sha256(canonical_args)`), and never treat an Advisory AI Jury score as automatic approval.
- `smartmcp__dry_run_cel_policy` and `smartmcp__scan_skill` are **`/mcp/core` operator tools** — on `/mcp` and `/api/mcp/control`, use `smartmcp__manage_policy_rule(action="preview")` (or `POST /api/v1/policies/preview`) to preview rules and `smartmcp__manage_skills(action="scan")` (supporting multi-file `files` bundles) to scan skills.
- Never confuse `-32040` (`TOOL_QUARANTINED`) with `-32041` (`POLICY_DENIED_CEL`) or `-32042` (`EGRESS_BLOCKED_SSRF`).

## 6. Verification Before Completion

Confirm the returned decision matches the expected policy effect:
```bash
smartmcp-bridge policies test stripe__create_refund -d '{"amount":1200}'
```
