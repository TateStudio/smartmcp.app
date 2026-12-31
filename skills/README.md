# SmartMCP Official Agent Skills

Ten `agentskills.io`-compliant workflow playbooks for AI assistants connected to SmartMCP Cloud.

Install any individual skill directly from [`https://smartmcp.app/.well-known/skills/index.json`](https://smartmcp.app/.well-known/skills/index.json) or browse the full pack below:

| Skill | Category | When to use | Quick install |
| :--- | :--- | :--- | :--- |
| [SmartMCP Cloud Quickstart](./smartmcp-quickstart/SKILL.md) | Onboarding | Use when creating a SmartMCP profile, connecting multiple MCP or OpenAPI servers, sealing credentials, and verifying live reads. | `npx skills add https://smartmcp.app --skill smartmcp-quickstart` |
| [Connect Multi-Client IDEs](./smartmcp-connect-ide/SKILL.md) | Onboarding | Use when connecting any of 36 AI clients to SmartMCP, running bridge init/doctor/scan, or verifying MCP 2026-07-28 negotiated extensions. | `npx skills add https://smartmcp.app --skill smartmcp-connect-ide` |
| [3rd-Party Developer REST API](./smartmcp-third-party-api/SKILL.md) | Developer API | Use when calling the SmartMCP REST API, exporting provider tool schemas, scanning skills, verifying HMAC webhooks, or reading RFC 9457. | `npx skills add https://smartmcp.app --skill smartmcp-third-party-api` |
| [Safety Rules & Approvals](./smartmcp-cel-governance/SKILL.md) | Security | Use when writing or previewing CEL rules, enabling Taint Lock or Advisory AI Jury, reviewing quarantined tools, or handling human MRTR writes. | `npx skills add https://smartmcp.app --skill smartmcp-cel-governance` |
| [REST API to MCP Connectors](./smartmcp-openapi-to-mcp/SKILL.md) | Integrations | Use when projecting OpenAPI 3.1 operations into SmartMCP tools, auditing verb annotations, scanning manifests, and pinning egress hosts. | `npx skills add https://smartmcp.app --skill smartmcp-openapi-to-mcp` |
| [Shared Team Memory & Lenses](./smartmcp-memory-graph/SKILL.md) | Memory Studio | Use when using opt-in ChronoGraph Vault notes, Briefs, Directives, Lenses, Canvases, GDPR erasure, local vault sync, or Agent Muscle Memory hints. | `npx skills add https://smartmcp.app --skill smartmcp-memory-graph` |
| [Context & Token Optimization](./smartmcp-token-optimization/SKILL.md) | Performance | Use when choosing SmartMCP exposure modes, tuning Adaptive Harness or Muscle Memory, bounding TOON/BPE payloads, or slicing spilled artifacts. | `npx skills add https://smartmcp.app --skill smartmcp-token-optimization` |
| [Enterprise Sign-In, Provisioning & Vaults](./smartmcp-enterprise-auth/SKILL.md) | Enterprise | Use when configuring OAuth 2.1 CIMD/DPoP, SAML/OIDC SSO, SCIM 2.0, BYOV vaults, Active Immune CI scans, SIEM sinks, or compliance exports. | `npx skills add https://smartmcp.app --skill smartmcp-enterprise-auth` |
| [Unified 2,625+ App Bridge](./smartmcp-unified-bridge/SKILL.md) | Integrations | Use when importing the Unified SaaS Bridge preset, scoping connector categories, binding regional hosts, and gating SaaS writes. | `npx skills add https://smartmcp.app --skill smartmcp-unified-bridge` |
| [Workspace Administration Controls](./smartmcp-core-workspace-mcp/SKILL.md) | Administration | Use when an operator manages profiles, quarantine diffs, audit logs, catalog search, skill scans, or session taint via /mcp/core. | `npx skills add https://smartmcp.app --skill smartmcp-core-workspace-mcp` |

> **Reminder:** Skills describe *how* to run a workflow — they never silently grant new account access or bypass human approvals. Screen any third-party skill before installing with `smartmcp-bridge scan <path>`.
