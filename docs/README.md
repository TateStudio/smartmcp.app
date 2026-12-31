# SmartMCP Cloud Documentation

Plain-English guides for connecting AI assistants, configuring safety rules and human approvals, using the official SDKs, and managing team workspaces on [SmartMCP Cloud](https://smartmcp.app).

| Guide | Section | Overview |
| :--- | :--- | :--- |
| [SmartMCP Cloud Platform Overview](./index.md) | Platform | Choose a profile endpoint, connect your tools, and manage discovery, permissions, and approvals in your workspace. |
| [Getting started with SmartMCP](./getting-started.md) | Onboarding | Create a profile, connect your first app, and run a verified tool call in Claude Code, Cursor, or ChatGPT in two minutes. |
| [Developer API and webhooks](./developer-api.md) | Developer API | Use a scoped key or OAuth token to call the REST API, integrate official SDKs, execute tools, and verify signed webhooks. |
| [Interactive OpenAPI 3.1 Reference](./api.md) | Developer API | Look up request parameters, authentication requirements, responses, and error codes in the OpenAPI reference. |
| [MCP 2026-07-28 Protocol & Token Engine](./mcp-protocol.md) | Protocol | Choose how clients discover tools, narrow a request to selected servers, and handle approvals, panels, and multi-agent delegation. |
| [Context Budget & Token Optimization](./token-optimization.md) | Protocol | Control how many tool schemas enter model context, eliminate redundant payload duplication, and measure real savings per profile. |
| [UTCP 1.0 Read-Only Discovery Manual](./utcp.md) | Protocol | Fetch a read-only UTCP 1.0 discovery manual to inspect and call a profile's REST tools from clients that do not speak MCP. |
| [Zero-Trust Security & CEL Policy Cookbook](./security.md) | Security | Understand how SmartMCP protects credentials, blocks unsafe tool behavior, requires human approvals, and enforces CEL rules. |
| [ChronoGraph Vault & Memory Studio](./memory.md) | Memory Studio | Enable memory for a profile, save notes to ChronoGraph Vault, and explore related records with Lenses and Spatial Canvas. |
| [Hosted Sandboxes, SmartMCP Desktop & CLI](./sandboxes.md) | Execution | Choose where a tool runs and how it reaches its provider. Connect hosted sandboxes, SmartMCP Browser, SmartMCP Desktop, or local CLI tools. |
| [Enterprise SSO, SCIM, BYOV & SIEM](./enterprise.md) | Enterprise | Configure company login (SSO), map directory groups to workspace roles, connect your own secret vault, and stream audit events to SIEM. |
| [Workspace Administration, RBAC & Billing](./workspace-admin.md) | Administration | Manage team roles, approvals, credential boundaries, member revocation, inbound triggers, billing plans, and troubleshooting. |

## Additional Resources

- **Interactive OpenAPI 3.1 Explorer:** [https://smartmcp.app/docs/api](https://smartmcp.app/docs/api)
- **Raw OpenAPI 3.1 Spec:** [https://smartmcp.app/api/openapi.json](https://smartmcp.app/api/openapi.json)
- **533 Audited Integrations:** [https://smartmcp.app/integrations](https://smartmcp.app/integrations)
- **36 AI Client Guides & 16 Harness Plugins:** [https://smartmcp.app/resources/plugins](https://smartmcp.app/resources/plugins)
- **10 Official Agent Skills:** [`../skills/README.md`](../skills/README.md)
