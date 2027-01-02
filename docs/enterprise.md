---
title: Enterprise SSO, SCIM, BYOV & SIEM
description: Configure company login (SSO), map directory groups to workspace roles, connect your own secret vault, and stream audit events to SIEM.
section: Enterprise
order: 11
---

# Enterprise Identity, BYOV Vaults & Compliance

Use SmartMCP's enterprise controls to manage company sign-in, sync team roles from your identity provider, keep upstream secrets in your own vault, and stream immutable audit telemetry to your SIEM.

## Company Login (SAML 2.0 / OIDC SSO) & SCIM 2.0

- **Single Sign-On (`/api/v1/sso`, `/api/v1/sso/verify-domain`):** Connect Okta, Microsoft Entra ID, or Google Workspace via OIDC (with encrypted client secrets or `private_key_jwt`) or SAML 2.0 (with full XML signature, audience, and replay verification). Registering a provider issues a DNS TXT verification token so you can confirm domain ownership inline in [Settings](https://smartmcp.app/settings).
- **SCIM 2.0 Directory Sync (`/api/scim/v2/Users`, `/Groups`):** Map directory groups straight to SmartMCP roles (`owner`, `admin`, `security_reviewer`, `developer`, `viewer`) and profiles. User creation requires a verified company email domain, and deprovisioning or role demotion immediately revokes sessions, workspace OAuth tokens, personal upstream grants, and workspace API keys across the platform.
- **Two-Factor Authentication & Sender-Constrained OAuth 2.1:** Users can enroll TOTP authenticator apps with backup codes in [Settings](https://smartmcp.app/settings). OAuth clients support PKCE `S256`, optional RFC 9449 DPoP sender-constrained tokens, and RFC 9207 issuer verification across both Workspace Control and MCP profile endpoints.

## Sharing a Profile Across a Team

When multiple teammates share one profile, keep two identities clear:

1. **Workspace sign-in** identifies the teammate calling SmartMCP and enforces their RBAC role and CEL rules.
2. **Upstream authorization** controls which external account is called (`user_delegated` personal OAuth grants keep each teammate's upstream account isolated; `shared_credential` uses a shared team token).

Create separate profiles when teams need distinct tool permissions, and review both SmartMCP membership and provider grants during offboarding.

## Bring-Your-Own-Vault (`BYOV`) Secret Providers

Keep upstream API keys inside your existing secrets manager instead of storing them in SmartMCP:

- **Supported vaults:** SmartMCP Managed Envelope KMS (default), AWS Secrets Manager, Azure Key Vault, 1Password Connect, Doppler, and HashiCorp Vault.
- **Zero persistence:** SmartMCP fetches ephemeral secrets over anti-SSRF pinned TLS into zeroized memory only when dispatching an approved call (`<= 60 s` TTL), without writing plaintext credentials to the database.
- **Key rotation & crypto-shredding:** Rotate per-tenant envelope keys on demand, or execute owner-only irreversible cryptographic key erasure (`POST /api/v1/compliance`, `{ action: "delete", confirmKeyName }`) from [Settings](https://smartmcp.app/settings).

## Workspace Hardening & Direct SIEM Streaming

- **Surface pinning (`pinnedSurface`):** Pin `local`, `cloud`, `shared_channel`, or `api` on any client binding so shared-channel CEL policies cannot be spoofed by client headers.
- **Trusted domains & expiring IP allowlists:** Restrict sign-in to verified email domains (`trusted_domains`) and enforce auto-expiring CIDR IP allowlists across both MCP profile endpoints and the Control Plane.
- **HIPAA Zero-Payload Retention & WORM audit retention:** Enable `zero_payload_retention` to hash audit payloads and disable cache/memory storage, pair with time-boxed support access (`<= 24 h`), and apply `7–2555` day immutable WORM retention strictly to audit exports (`worm-audit/`).
- **Direct SIEM & observability sinks:** Stream payload-free **OpenTelemetry OTLP/HTTP JSON** telemetry and signed alerts to **Slack**, **Microsoft Teams**, **PagerDuty**, **Datadog Logs**, **Splunk HEC**, **Grafana Loki**, **RFC 5424 Syslog**, or custom HMAC-SHA256 webhooks — correlated end-to-end with `X-SmartMCP-Trace-Id` and 24 customer-safe error categories (`codeKey`, `component`, `retryable`) that never leak stack traces or internal endpoints.
- **Integration certification & live health separation:** Audit connector posture cleanly using **`L1`–`L5` certification levels** (`L1 — Listed` through `L5 — Certified`) tracked separately from live provider operational health (`operational`, `degraded`, `incident`, `unknown`) and the **16-state connection lifecycle**.

## Enterprise Multi-Agent Governance, Verification & Labs

- **Admin-gated orchestration:** Only workspace `owner` or `admin` roles can enable `orchestrator` mode, raise hop limits (`maxDelegationDepth`), or toggle profile security-posture flags. Subordinate `worker` profiles stay locked (`maxDelegationDepth = 0`).
- **BYOK & private-VPC agents:** Connect remote A2A agents, 12 curated BYOK providers, local coding agents (`bridge_acp`), or on-prem GPU clusters (`bridge_ollama`) over outbound-only HTTPS bridges with zero open inbound ports.
- **Unified Task Center, Handoffs & 10-Workflow Verification:** Audit and control multi-step work in `/tasks` (`/api/v1/tasks*`, enforcing creator/security-reviewer ownership, comments/decisions, cross-assistant continuation, and optimistic CAS on cancel/resume), transfer active work through signed single-use `/handoffs/[offerId]` offers with monotonic taint propagation, and verify high-impact mutations across 10 core workflows via independent read-only provider readbacks (never allowing self-verification or service-key self-attestation).
- **Named Connected Account isolation (`/api/v1/accounts`):** Teammates can maintain distinct labeled accounts per provider (`work`, `personal`, `billing`) with masked identities, explicit alias or profile-default binding, **zero silent fallback** (`ACCOUNT_SELECTION_REQUIRED` / `PINNED_ACCOUNT_UNAVAILABLE`), and active task/workflow dependency checks before revocation.
- **Visual Field-Level Permissions & Zero-Write Policy Impact Simulation (`/api/v1/policies`, `/api/v1/policies/simulate-impact`):** Compile structured capability and field-level permission matrices (`allow` / `ask` / `block` across argument bounds, allowed domains, and fail-closed `requireCleanTaint` taint guards) into authoritative CEL rules and tool lenses. Posture-weakening edits (deleting or relaxing `deny`/`require_mrtr_approval` rules or allowing sensitive-write patterns) are locked to human workspace admins (`403 POLICY_WEAKENING_BLOCKED` for service API keys), and proposed rules can be tested safely against historical traffic using zero-write impact simulation before saving.
- **Temporary Task-Scoped Access Leases (`/api/v1/temporary-access`):** Grant time-bounded, call-limited access to an explicit tool and resource allowlist scoped to a single task or delegation run (referenced via `_meta["io.smartmcp/temporaryLeaseId"]`). Write-capable or non-human lease requests start in `awaiting_approval` until approved by an authorized reviewer.
- **Hierarchical Execution & Spending Limits (`/api/v1/budgets`):** Enforce daily caps on tool calls, external writes, and token budgets across workspace, profile, workflow, and principal scopes — failing closed with `429` / `-32048` (`BUDGET_LIMIT_EXCEEDED`) and automatic pause-on-exhaustion rather than overspending.
- **Compatibility Monitoring (`/api/v1/compatibility`):** Track upstream connector schema and annotation changes continuously, distinguishing safe additions from breaking parameter removals or permission-broadening drift so teams can remediate workflows before silent breakage.
- **Workflow Reliability Scorecards (`/api/v1/analytics/scorecards`):** Measure production workflow reliability and held-out eval quality with Wilson 95% confidence intervals and `pass^k` repeatability metrics without hiding incomplete or unverified runs.
- **Offline Ed25519 Receipt Verification (`GET /.well-known/smartmcp-receipts-jwks.json`):** High-impact actions and tasks emit cryptographically signed, hash-chained Execution Receipts (`/api/v1/tasks/{taskId}/receipt`, `/api/v1/governance/receipts`) that auditors and external compliance systems can verify completely offline against SmartMCP's published Ed25519 JWKS.
- **Default-off Governance Labs (`/api/v1/governance/labs`):** All five opt-in lab foundations (`SMARTMCP_AUTOPILOT_ENABLED`, `SMARTMCP_REPLAY_ENABLED`, `SMARTMCP_INTELLIGENCE_ENABLED`, `SMARTMCP_MARKETPLACE_ENABLED`, `SMARTMCP_DIGITAL_TWIN_ENABLED`) ship disabled by default and fail closed (`403 FEATURE_DISABLED`) until explicitly opted in.
- **Signed delegation & human review:** Every delegated call verifies signed provenance headers, enforces loop and depth limits, propagates session taint, and routes local agent permission prompts straight into [Approvals](https://smartmcp.app/approvals).
- **CI/CD Skills Firewall (`SARIF 2.1.0`):** Screen third-party skills and MCP manifests in CI pipelines using `smartmcp-bridge scan <path> --sarif` or `POST /api/v1/skills/scan`.
