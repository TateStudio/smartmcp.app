# Changelog

Customer-facing release notes for **SmartMCP Managed Cloud**, official SDKs (`@smartmcp/sdk` and `smartmcp`), universal 16-harness plugins, Agent Skills, and `smartmcp-bridge`.

Also published live at [https://smartmcp.app/changelog](https://smartmcp.app/changelog).

## [2027.01.1] — 2027-01-02

### Workflow Governance, Named Accounts, Multi-Step Discovery, Accessibility & Public Beta Launch

- **Multi-Step Intent Discovery & Safe Local Drafts:** Upgraded tool discovery with structured multi-step planning (`_meta["io.smartmcp/discovery"].suggestedPlan`), argument-fit ranking, provider-aware abstention (`unavailableProviders`), and clear separation between read steps, local drafts, and approval-gated external writes.
- **Named Connected Accounts & Cross-Assistant Continuity:** Added multi-account aliases (`work`, `personal`, etc.) and optional per-app defaults via `/api/v1/accounts` with zero silent cross-account fallback, targeted single-account disconnect, collaborative task comments/decisions, secret-free cross-assistant continuation briefs (`#token=...` masked by default), and strict reconciliation before retrying uncertain writes.
- **Authoritative Verification Coverage & Offline Ed25519 Receipt Keys:** Unified task verification coverage (`verified`, `partially_verified`, `contradicted`, `reported_unverified`, `tainted_blocked`) across Tasks, Receipts, Handoffs, Scorecards, and Replay, and published public Ed25519 verification keys at `GET /.well-known/smartmcp-receipts-jwks.json`.
- **Visual Field-Level Permissions, Leases, Budgets & Team Packs:** Expanded the Developer API to **`158` paths / `276` operations** with visual field-level policies, zero-write Policy Impact Simulation, Temporary Task-Scoped Access Leases, Hierarchical Execution & Spending Limits, Compatibility Monitoring, user-controlled ChronoGraph Vault feedback & correction, Wilson-CI / `pass^k` workflow scorecards, shareable versioned profile packages, 7 Quick-start Role Kits, and 6 Business & Personal AI Team Packs.
- **Public Beta Launch Polish & WCAG 2.2 AA Accessibility:** Redesigned the project `README.md` with custom artwork, converted `/preview` and `/integrations` to fast statically rendered pages, added explicit social sign-in error recovery on `/login`, hardened public discovery rate limits, and completed 101 automated WCAG 2.2 AA accessibility scans (`0` violations).

## [2026.12.10] — 2026-12-31

### Late-2026 Protocol & Sandbox Standards, 12-Language Storefront & Workspace, and Plain-English Docs Overhaul

- **Official Late-2026 OAuth, DPoP & Sandbox Hardening:** Added full RFC 9449 DPoP + `DPoP-Nonce` retry handling, RFC 8414 metadata discovery, RFC 9207 issuer validation, and SEP-2243 protocol headers across `@smartmcp/sdk` (TypeScript) and `smartmcp` (Python); enabled isolated Node 26 `--permission` and Playwright browser sandboxes plus Python resource caps.
- **Live Agentic Execution Governance & Ed25519 Receipt Verification:** Wired Sealed Handles (`$smcp:...` zero-exposure references), declarative Tool Lenses, Lethal-Trifecta enforcement, Reversibility Escrow & State-Pinned Diff-Carts, 48-hour Shadow X-Ray telemetry, and offline-verifiable Ed25519 signed governance receipts end-to-end.
- **12-Language Storefront, Sign-In & Workspace Localization:** Added instant switching across English, Chinese, Japanese, Korean, Vietnamese, Thai, Spanish, German, Arabic (full RTL), Indonesian, French, and Hindi (`1,094` localized keys per language).
- **Plain-English Cloud Documentation & Open-Source Package Polish:** Rewrote all 12 SmartMCP Cloud guides for fast scanning and practical depth, expanded the universal plugin bundle across 16 AI harnesses (`v2026.12.1`, `88` generated plugin files, 4-way Secret Guard hooks), and shipped this standalone Apache-2.0 open-source repository.

## [2026.12.9] — 2026-12-30

### Agentic Execution Governance: Sealed Handles, Tool Lenses, Reversibility Escrow & Signed Receipts

- Launched SmartMCP's 5-pillar Agentic Execution Governance suite across the gateway, Policy Studio, and Developer API (`123` paths / `214` operations): zero-exposure Sealed Handles, cross-provider strict Tool Lenses, R0/R1/R2 Reversibility Escrow and State-Pinned Diff-Carts, 48-hour Shadow X-Ray rule synthesis, redacted replay cassettes, and RFC 6962 / Ed25519 signed governance receipts.

## [2026.12.8] — 2026-12-30

### 533-Integration Expansion, Official Vendor Re-Audit & Plain-English Catalog Polish

- Expanded the audited integration catalog from `417` to **`533` apps** (**`103`** live-verified, `62` zero-auth, `498` official vector marks), aligned endpoints and OAuth egress domains against vendor documentation, and rewrote `94` integration summaries into clear plain English.

## [2026.12.4 – 2026.12.7] — 2026-12-27 to 2026-12-28

### Zero-Trust Hardening, ChronoGraph Vault Armor, Skills Firewall & 4-Way Secret Guard

- Added universal read-time quarantine and `<smartmcp_memory>` XML recall armor across every ChronoGraph Vault tool and MCP resource.
- Expanded the polyglot Zero-Trust Skills Firewall and 4-way local client Secret Guard hooks (`secret-guard.mjs`, OpenCode, Pi, and Hermes Python) with zero first-party false positives.
- Unified dynamic wire-cap framing, exact UTF-8 artifact pagination, minimum-relevance tool discovery, and `100%` policy preview parity across `/mcp` and `/api/mcp/control`.

## [2026.12.3] — 2026-12-24

### Production Experience Overhaul & 28-Tool In-Chat Workspace Control

- Shipped Warm Paper Light (default) and Deep Slate & Surgical Emerald Dark themes, streamlined workspace and onboarding views, interactive OpenAPI 3.1 explorer, and expanded In-Chat Workspace Control from `20` to **`28` tools** plus `3` interactive MCP App side panels.

## [2026.12.2] — 2026-12-17

### Official TypeScript & Python SDKs, Enterprise Controls & 36 Client Guides

- Released zero-dependency `@smartmcp/sdk` (TypeScript) and `smartmcp` (Python) SDKs with drop-in adapters for Vercel AI SDK, OpenAI, Anthropic, Gemini, Google ADK, LangChain, and CrewAI, alongside atomic policy rollbacks, SSO DNS verification, TOTP MFA, and `36` client setup guides.

## [2026.12.1] — 2026-12-12

### Active Immune System, A2A Delegation & Zero-Trust Code Mode

- Introduced the pre-install Skills Firewall (SARIF 2.1.0), opt-in Runtime Taint Lock, Optional Advisory AI Jury, multi-agent `smartmcp_delegate` coordination, zero-secret Code Mode sandboxes, and the universal 16-harness plugin bundle.

## [2026.10.0 – 2026.11.0] — 2026-10-18 to 2026-11-24

### MCP 2026-07-28 Protocol Engine, ChronoGraph Vault & Zero-Trust Foundation

- Shipped the native `MCP 2026-07-28` Streamable HTTP gateway, dual-mode exposure (`native_progressive`, `hybrid`, `meta_surface`), opt-in ChronoGraph Vault memory, Vault KMS envelope encryption, CEL guardrails, SAML/OIDC SSO, SCIM 2.0, WORM audit archiving, SmartMCP Browser, and `smartmcp-bridge`.
