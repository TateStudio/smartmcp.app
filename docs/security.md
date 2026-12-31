---
title: Zero-Trust Security & CEL Policy Cookbook
description: Understand how SmartMCP protects credentials, blocks unsafe tool behavior, requires human approvals, and enforces CEL rules.
section: Security
order: 8
---

# Zero-Trust Security & CEL Policy Cookbook

A SmartMCP profile controls which apps an assistant can see, and its rules decide which calls run freely, pause for human approval, or get blocked.

## Keep boundaries clear between apps

Reading from one system and writing to another are separate steps. Limit each connection's permissions to what the job actually needs, check the destination account before approving a write, and remember that two servers inside the same profile **never** share each other's credentials.

## How SmartMCP protects every tool call

### 1. Zero-Secret Credential Handling
- **Encrypted at rest, zeroized in memory:** Upstream API keys and OAuth tokens are encrypted per workspace with SmartMCP Managed Envelope KMS (or your own external vault) and decrypted only at the moment an approved call leaves the gateway. Credentials never enter prompts, client dotfiles, or sandbox environments.
- **Safe OAuth refresh & origin protection:** Concurrent calls on an expiring personal OAuth grant share a single refresh request so rotating tokens do not fail under load. Changing an existing OpenAPI server's destination domain requires workspace admin approval and explicit confirmation.

### 2. Network & Input Protection
- **Pre-policy argument validation:** Every tool call is checked against its JSON Schema *before* running policy rules, creating an approval request, or calling an upstream server. Invalid calls return actionable hints immediately instead of cluttering the human approval queue.
- **Anti-SSRF & no surprise redirects:** Outbound gateway calls disable automatic redirects, validate resolved IP addresses before connecting, and block private networks, loopback addresses, and cloud metadata endpoints.

### 3. Prompt-Injection, Secret Scrubbing & Memory Safety
- **Dual-direction secret scrubbing (DLP):** SmartMCP scans both outbound tool arguments and inbound responses so leaked API keys, private keys, or tokens are redacted before they leave for external apps or enter your model's context.
- **Prompt-injection & invisible-character defense:** Suspicious instruction overrides, hidden directional/invisible Unicode smuggling, and shell-pipe payloads are blocked before they reach your assistant.
- **Armored & quarantined memory:** Recalled [ChronoGraph Vault](./memory.md) notes always arrive wrapped inside `<smartmcp_memory>` tags so saved text is treated as data, not instructions. Stored entries are also re-checked at read time and automatically quarantined if they contain prompt-injection patterns.

### 4. Skills Firewall & Local Secret Guard
- **Pre-install Skills Firewall (`0–100` score + SARIF 2.1.0):** Automatically scans uploaded or remote `SKILL.md` packages and bundled scripts for prompt injection, credential harvesting, stealth instructions, untrusted package registries, and hidden network exfiltration—without flagging legitimate documentation. Run it locally anytime with `smartmcp-bridge scan <path>` or via `POST /api/v1/skills/scan`.
- **Local client Secret Guard:** Bundled plugins across Claude Code, Cursor, Codex, Antigravity, Copilot, OpenCode, Pi, and Hermes inspect local file edits and shell commands before they run, blocking accidental raw API keys, PEM keys, or obfuscated secrets from being written to disk.

### 5. Human Approvals, Drift Quarantine & Runtime Taint Lock
- **Automatic pause on sensitive writes:** Destructive operations (such as deletes, payments, shell execution, or high-impact profile/binding changes) pause automatically for human review in [Approvals](https://smartmcp.app/approvals) whenever no explicit `allow` rule matches. Every single-use approval locks to the exact tool and exact arguments—changing an argument forces fresh review, and sensitive writes can never be saved as "Always Allow."
- **Rug-pull & schema drift quarantine:** SmartMCP pins each tool's description and schema fingerprint locally. If a remote server silently changes a tool definition or Agent Card, SmartMCP quarantines that tool (`-32040`) until a reviewer inspects the diff and re-approves it.
- **Runtime Taint Lock (opt-in per profile):** When enabled, reading untrusted external content (like a web scraper or external email) marks the active session tainted (`ctx.session_tainted == true`). Any subsequent write, external send, or Code Mode script automatically pauses for human approval until an admin or security reviewer clears the taint in an interactive browser session.
- **Optional Advisory AI Jury (off by default):** You can pick up to 3 verified agents to post a `0–100%` safety check on pending approvals. The jury is strictly advisory—**a human always approves or denies**.

### 6. Agentic Execution Governance (Opt-In per Profile)
Enable advanced execution guardrails per profile in [Rules](https://smartmcp.app/policies) → **Execution Governance** or via `PATCH /api/v1/profiles/{profileId}` (admin-only):
- **Zero-Exposure Sealed Handles:** Automatically replace sensitive fields in tool responses (like customer SSNs, tokens, or account IDs) with opaque `$smcp:...` handles so the AI can pass them safely into approved follow-up calls without ever seeing the raw secret in chat.
- **Declarative Tool Lenses:** Lock fixed parameter values server-side (such as a specific Slack channel, GitHub repo, or billing environment) and restrict what parameters the model can change.
- **Reversibility Escrow & State-Pinned Diff-Carts:** Give medium-risk writes a human cancel/release cooldown window, and hold high-impact changes in a state-pinned Diff-Cart that automatically aborts if the underlying record changed before approval.
- **48-Hour Shadow X-Ray & Signed Governance Receipts:** Observe live traffic for 48 hours without blocking workflows to generate ready-to-enable rules, and verify cryptographically signed (Ed25519) audit receipts offline for compliance reviews.

### 7. Workspace, Multi-Agent & Tenant Hardening
- **Structural tenant isolation:** Every tenant record is isolated at the database row level with least-privilege credentials. HIPAA Zero-Payload Retention mode hashes audit payloads and blocks cache/memory storage.
- **Surface pinning & multi-agent provenance:** Pin a client binding's surface (`local`, `cloud`, `shared_channel`, or `api`) so shared-channel CEL rules cannot be spoofed. Delegated agent calls carry signed provenance headers enforcing maximum hop depth, loop detection, and taint propagation.
- **Account & workspace hardening:** Protect sign-ins with TOTP two-factor authentication, trusted email domains, expiring IP allowlists, strict `Cache-Control: no-store` headers on secret/export endpoints, CSV formula-injection neutralization, and owner-only cryptographic key erasure.

## 1-Click Starter Safety Rules

You do not need to write CEL expressions by hand to stay safe. Open [Rules](https://smartmcp.app/policies) and click **Install 5 starter rules** to add five recommended human-approval (`require_mrtr_approval`) guardrails in one click:

1. `*__delete_*` — pause destructive deletes for human review
2. `*__drop_*` — pause table or resource drops for human review
3. `*__merge_*` — pause pull-request or branch merges for human review
4. `*__send_*` — pause outbound emails, messages, or webhooks for human review
5. `*` when `ctx.session_tainted == true` — pause sensitive actions whenever a session has read untrusted external content

## Verified CEL Variable Context

When writing custom rules, CEL expressions can inspect the validated tool arguments and caller context:

| Namespace | Available Fields | Example Expression |
| :--- | :--- | :--- |
| `args` | Validated JSON tool inputs (`amount`, `sql`, `base`, `url`, `to`, `sensitivity`, etc.) | `args.amount > 500 \|\| args.base == "main"` |
| `ctx` | `tool_name`, `server_slug`, `tenant_id`, `profile_id`, `client_binding_id`, `user_sub`, `user_role`, `client_name`, `exposure_mode`, `sensitivity`, `scopes`, `proof_bound`, `surface`, `surface_pinned`, `acting_user_sub`, `is_shared_surface`, `hop_depth`, `origin_agent`, `act_chain`, `run_id`, `delegation_tainted`, `session_tainted`, `taint_source_tool` | `ctx.session_tainted \|\| (ctx.is_shared_surface && ctx.user_role != "admin")` |
| `ctx.user_role` | Workspace roles: `owner`, `admin`, `security_reviewer`, `developer`, `viewer` | `ctx.user_role == "owner" \|\| ctx.user_role == "admin"` |

### Dry-Run Before Enforcing

Test saved rules safely without calling any upstream app using [Test a tool](https://smartmcp.app/workbench), `POST /api/v1/policies/preview`, or `smartmcp__manage_policy_rule(action="preview")` from chat. Previews match live enforcement—including automatic human-approval escalation on destructive tools and governance mutations—and both `deny` and `require_mrtr_approval` rules fail closed if an optional argument key referenced by the rule is missing.

## CEL Policy Cookbook (22 example rules) [#cel-policy-cookbook]

Create rules in [Rules](https://smartmcp.app/policies) or via `POST /api/v1/policies`:

| # | Pattern | CEL Condition | Effect | Purpose |
| :-: | :--- | :--- | :--- | :--- |
| 1 | `stripe__stripe_api_write` | `args.amount > 500` | `require_mrtr_approval` | Require human approval on Stripe write/refund calls above 500 |
| 2 | `*__delete*` | `ctx.user_role != "owner" && ctx.user_role != "admin"` | `deny` | Block destructive deletes for non-admins |
| 3 | `postgres__query` | `!args.sql.startsWith("SELECT ")` | `deny` | Filter a SQL text prefix (pair with a read-only database role) |
| 4 | `github__merge_pull_request` | `args.base == "main"` | `require_mrtr_approval` | Gate main branch merges behind human approval |
| 5 | `slack__post_message` | `args.channel.startsWith("#announce")` | `require_mrtr_approval` | Guard org-wide Slack broadcasts |
| 6 | `smartmcp_desktop__*` | `ctx.tool_name != "smartmcp_desktop__snapshot"` | `require_mrtr_approval` | Require human sign-off before OS click or keyboard actions |
| 7 | `aws__*` | `args.region != "us-east-1" && args.region != "eu-west-1"` | `deny` | Enforce regional cloud infrastructure boundaries |
| 8 | `jira__transition_issue` | `args.status == "Done" && ctx.user_role == "viewer"` | `deny` | Prevent read-only clients from closing tickets |
| 9 | `smartmcp_browser__navigate` | `!args.url.startsWith("https://")` | `deny` | Require HTTPS on cloud browser navigation |
| 10 | `memory__remember` | `args.sensitivity == "restricted"` | `require_mrtr_approval` | Review restricted ChronoGraph Vault writes |
| 11 | `resend__send_email` | `size(args.to) > 10` | `require_mrtr_approval` | Prevent bulk email blasts without sign-off |
| 12 | `linear__create_issue` | `args.priority == 1` | `allow` | Permit urgent issue triage cleanly |
| 13 | `cloudflare__purge_cache` | `args.purge_everything == true` | `require_mrtr_approval` | Guard full-zone CDN cache purges |
| 14 | `hubspot__*export*` | `true` | `require_mrtr_approval` | Gate bulk CRM exports behind approval |
| 15 | `smartmcp__*` | `ctx.user_role != "owner" && ctx.user_role != "admin"` | `deny` | Lock `/mcp/core` workspace control tools strictly to admins |
| 16 | `*__delete*` | `ctx.is_shared_surface` | `require_mrtr_approval` | Require human sign-off when a shared-channel or cloud agent requests a delete |
| 17 | `github__merge_pull_request` | `ctx.is_shared_surface && ctx.acting_user_sub != ctx.user_sub` | `require_mrtr_approval` | Route shared-channel merges steered by another teammate to private review |
| 18 | `*__delete*` | `ctx.hop_depth > 0` | `deny` | Prevent any delegated worker agent (`hop_depth > 0`) from running destructive deletes |
| 19 | `stripe__*` | `ctx.delegation_tainted` | `require_mrtr_approval` | Require human sign-off whenever a tainted delegation chain invokes billing tools |
| 20 | `github__merge_pull_request` | `ctx.origin_agent != "" && !("reviewer" in ctx.act_chain)` | `require_mrtr_approval` | Require human review on delegated PR merges unless a verified `reviewer` ran first |
| 21 | `*__send*` | `ctx.session_tainted` | `require_mrtr_approval` | Pause outbound sends for approval once a session has read untrusted external content |
| 22 | `stripe__*` | `ctx.session_tainted && ctx.taint_source_tool.startsWith("brightdata__")` | `deny` | Hard-block billing actions in a session tainted by web scraping until taint is cleared |
