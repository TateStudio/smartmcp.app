---
name: smartmcp-enterprise-auth
description: Use when configuring OAuth 2.1 CIMD/DPoP, SAML/OIDC SSO, SCIM 2.0, BYOV vaults, Active Immune CI scans, SIEM sinks, or compliance exports.
---

# Enterprise Identity, BYOV Vaults & Compliance Hardening

## Plan a reversible sign-in test

Identify the organization, profile, identity provider and exact callback or resource URL. Use a permitted test identity and a separate account with a narrower role. Check the intended landing page, permitted reads, denied actions and session revocation. Confirm a recovery path before enforcing a change that could lock out the administrators.

Use secure setup fields for private values. In a handoff retain only the stage, time, safe error code and account alias. If an identity provider or administrator must act, state the pending step. Never infer organization-wide readiness from one successful login.

Start from the profile gateway URL, read its path-scoped protected-resource metadata, match the exact `resource` identifier (including path), and verify the authorization server issuer (`iss`) in the authorization response. Keep workforce SSO test accounts separate from profile-scoped API identities. [RFC 9728](https://www.rfc-editor.org/rfc/rfc9728.html) · [RFC 9207](https://www.rfc-editor.org/rfc/rfc9207.html)

## 1. Workforce & Agent Cryptographic Identity

- **OAuth 2.1 + PKCE (`S256`) + CIMD + DPoP + RFC 9207 `iss`:** Native on `https://smartmcp.app/mcp`, `https://smartmcp.app/mcp/{profile_slug}`, and `/api/mcp/control` with OAuth 2.1 CIMD (`draft-ietf-oauth-client-id-metadata-document-03`), path-scoped PRM (`/.well-known/oauth-protected-resource/mcp`, `/mcp/{profile_slug}`, `/api/mcp/control`), `authorization_response_iss_parameter_supported: true` (emitting RFC 9207 `iss` on both success and error redirects), `"none"` in `token_endpoint_auth_methods_supported`, aligned issuer canonicalization, `at+jwt` / `azp` claim validation, RFC 9449 DPoP (`EdDSA`, `ES256`, `RS256`, `PS256`) with normalized `htu` checks across both Workspace Control and the Data Plane, exact-host RFC 8252 port-agnostic loopback redirects (`127.0.0.1`, `localhost`, `[::1]`), strict `Origin` `403` DNS-rebinding guards, JSON-RPC `-32022` protocol rejection, and CEL `ctx.proof_bound`.
- **Discovery-Only Scope Option (`mcp:tools:read`):** Restricts callers strictly to **tool discovery and schema inspection** (`tools/list`, `smartmcp_discover`, `GET /mcp/{slug}/tools`); invoking any tool (even `readOnlyHint: true`) requires `mcp:tools:call` (or `mcp:tools`).
- **Cryptographic SAML 2.0 / OIDC SSO (`/api/v1/sso`):** Supports OIDC (PKCE + JWKS `id_token` validation) and SAML 2.0 (SP HTTP-Redirect/HTTP-POST ACS with full XMLDSig + replay protection). Pass `{ "kind": "sso_provider" | "scim_token" | "group_mapping", ... }` to `POST /api/v1/sso`.
- **SCIM 2.0 Directory Sync (`/api/scim/v2/Users`, `/Groups`):** Maps identity groups to SmartMCP's 5 canonical RBAC roles: **`owner`**, **`admin`**, **`security_reviewer`**, **`developer`**, and **`viewer`**. Deprovisioning checks tenant membership and immediately revokes active sessions, OAuth access/refresh tokens, and workspace API keys.
- **EMA/XAA (`ID-JAG`) & Scoped OAuth Refresh:** Exchanges enterprise assertions with strict audience/scope binding and forwards granted `scope` parameters across automatic single-flight refresh grants (required by providers such as Microsoft Entra ID).
- **Named Connected Accounts (`/api/v1/accounts`):** Users can link multiple personal accounts per provider (`work`, `personal`, `billing`) with masked identities, explicit alias/default selection (`_meta["io.smartmcp/accountAlias"]` / `_meta["io.smartmcp/grantId"]`), **zero silent fallback** (`ACCOUNT_SELECTION_REQUIRED` / `PINNED_ACCOUNT_UNAVAILABLE`), and active task/workflow dependency checks before revocation.
- **Scoped Service API-Key Agent Identities (`/api/v1/api-keys`, `/team`):** Issue profile-bound service principal API keys with full OAuth client-binding parity (`clientBindingId`), per-key execution budgets (`rpmLimit`, `monthlyQuota`, `maxConcurrentRequests`), actor-isolated sub-profile memory (`isolateMemoryByActor`), and admin-governed memory clearance controls (`maxMemorySensitivity`, `allowUntrustedMemory`). Non-admins cannot mint `api:admin` or `mcp:admin` keys or escalate memory clearances.

Gateway login establishes the agent's SmartMCP identity independently from upstream provider credentials. Verify each upstream's account, scopes, and target host separately. Sealing a new credential replaces the server's existing credential — use distinct connections/profiles for separate provider accounts, and verify rotation with credential metadata plus an authorized read (keeping raw tokens out of evidence).

## 2. Bring Your Own Vault (BYOV) & Zero-Secret Egress

Configure external secret backends via `/api/v1/vaults` without exposing secrets to agents or local configs:
- **Supported backends:** SmartMCP Managed Envelope KMS (default), AWS Secrets Manager (SigV4), Azure Key Vault, 1Password Connect, Doppler, and HashiCorp Vault.
- **Egress guarantees:** Secrets remain AAD-bound to `(tenant_id, server_id, target_domain)`, decrypted ephemerally inside zeroized RAM buffers with post-DNS IP pinning and zero HTTP redirects (`-32042` `EGRESS_BLOCKED_SSRF` on SSRF attempts). In Workspace Control, `smartmcp__connect_server` likewise enforces fail-closed HTTPS + anti-SSRF validation (sync URL/IP checks, empty-userinfo `@` rejection, DNS resolution, and mid-probe DNS-rebinding rejection returning `ssrf_blocked` without persisting or emitting connect cards).
- **Shared tenant connector mounts (`/api/v1/mounts`, `/profiles`):** Mount a single credential-sealed connector across additional agent profiles with per-mount `readOnlyOverride`, `aliasSlug`, and `allowedToolPatterns` glob restrictions so autonomous fleets reuse approved connectors without duplicating vendor credentials or weakening egress isolation.

## 3. Workspace Hardening, Active Immune System, Firewall Allowlists & SIEM

- **Network & Surface Controls (`/api/v1/workspace`, `/api/v1/compliance`):** Configure `trustedDomains` (`@company.com`), expiring CIDR `ipAllowlists` (enforced post-binding consistently across bare `/mcp`, profile-scoped routes `/mcp/{slug}` / `/v1/p/{profile_id}`, and Control Plane endpoints; include `160.79.104.0/21`, `153.61.208.0/20`, and `2607:6bc0::/48` when permitting hosted Claude Connectors), binding-pinned `pinnedSurface`, HIPAA zero-payload retention, and `<= 24 h` revocable support consent.
- **Active Immune System Governance:** Enable opt-in **Runtime Taint Lock** (`taintLockEnabled`) and **Optional Advisory AI Jury** (`aiJuryEnabled`, max 3 verified jurors showing a `0–100%` safety score — strictly advisory; humans always approve or deny MRTR calls) per profile via `PATCH /api/v1/profiles/{profileId}`, and gate third-party skills in CI with `smartmcp-bridge scan <path> --sarif` or `POST /api/v1/skills/scan`.
- **Upstream OAuth Rollout Readiness:** Distinguish auto-discoverable DCR/CIMD connectors from CIMD-only or pre-registered Enterprise OAuth apps, and ensure every provider's authorization server host is listed in `egressDomains`.
- **Temporary Access Leases, Hierarchical Budgets & Shareable Profile Packages:** Issue time-bounded, call-limited tool/resource leases via `/api/v1/temporary-access` (write-capable or non-human leases start awaiting approval), enforce hierarchical daily caps across workspaces, profiles, workflows, and principals via `/api/v1/budgets` (`429` / `-32048` `BUDGET_LIMIT_EXCEEDED`), and export or import credential-free, SHA-256-pinned **Shareable Versioned Profile Packages** via `/api/v1/profile-packages`.
- **SIEM, Tamper-Evident Audit & Offline Ed25519 Receipt Verification:** Stream hash-chained events to **Datadog Logs** (`datadog_logs`), **Splunk HEC** (`splunk_hec`), **Grafana Loki** (`grafana_loki`), **Syslog TLS** (`syslog_tls`), Slack, Teams, PagerDuty, or `X-SmartMCP-Signature-256: v1=<hex>` HMAC webhooks (`/api/v1/webhooks`). Export signed CSV/JSON logs via `GET /api/v1/audit/export` (`api:admin` or `security_reviewer`), and verify signed task/governance Execution Receipts (`/api/v1/tasks/{taskId}/receipt`, `/api/v1/governance/receipts`) completely offline against **`GET /.well-known/smartmcp-receipts-jwks.json`**.

## 4. Red Flags — Never Do This

- Never pass role `member` to SCIM or `/api/v1/members` — use `owner`, `admin`, `security_reviewer`, `developer`, or `viewer`.
- Never send `{ "action": "provider" }` to `POST /api/v1/sso` (`400` — use `{ "kind": "sso_provider" }`).
- Never pass tokens in URL query strings (`?token=` or `?apiKey=`) — use `Authorization: Bearer ...` or `X-API-Key`.
- Never place interactive bot challenges in front of `/.well-known/*` discovery endpoints (breaks `< 10s` OAuth handshakes).
- Never expect unverified self-service upgrades to `"enterprise"` via `PATCH /api/v1/billing`.

## 5. Verification Before Completion

Confirm path-scoped PRM and OAuth Authorization Server CIMD / RFC 9207 discovery exit `0`:
```bash
curl -fsS "https://smartmcp.app/.well-known/oauth-protected-resource/mcp" | jq '.resource'
curl -fsS "https://smartmcp.app/.well-known/oauth-authorization-server" | jq '{cimd: .client_id_metadata_document_supported, iss_param: .authorization_response_iss_parameter_supported}'
```
