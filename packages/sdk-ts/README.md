# `@smartmcp/sdk`

Official **zero-dependency** TypeScript/JavaScript SDK for **SmartMCP Cloud** (`MCP 2026-07-28`), zero-trust tool execution, Connect Links, OAuth 2.1 + PKCE, webhook signature verification, and drop-in adapters for **Vercel AI SDK**, **OpenAI**, **Anthropic**, **Gemini**, and **LangChain**.

## Install

```bash
npm install @smartmcp/sdk
```

## Features

- **Zero Runtime Dependencies (`"dependencies": {}`):** Built strictly on standard `fetch`, `URL`, `AbortController`, and WebCrypto `crypto.subtle` across Node `>=20`, Cloudflare Workers, Vercel Edge, Deno, Bun, and browsers.
- **MCP `2026-07-28` Streamable HTTP:** `discoverServer()`, `initialize()`, `listTools()`, `callTool()`, `getTask()`, `updateTask()`, `cancelTask()`, `listResources()`, `readResource()`, `listSkills()`, `getSkill()`, and `close()` / `deleteSession()` with automatic `MCP-Protocol-Version`, `Mcp-Method`, `Mcp-Name`, and `Mcp-Session-Id` headers plus SSE/JSON parsing.
- **Dynamic Auth, RFC 9449 DPoP (`DPoP` scheme + `DPoP-Nonce`), No-Redirect & Safe Retries:** Supports static `apiKey`, async `tokenProvider`, RFC 9449 `dpopProofProvider` `({ method, url, accessToken, nonce })` with automatic `Authorization: DPoP <token>` binding (§7.1) and single-retry `DPoP-Nonce` challenge handling (§8/§9), `redirect: "error"` fail-closed redirect blocking on all gateway and OAuth requests, `timeoutMs` (`60000` default), and `maxRetries` honoring `429 Retry-After` (retrying `503` strictly on `GET`/`HEAD`, explicit `idempotencyKey`, or safe read-only RPC methods — never mutating `tools/call` without an idempotency key).
- **Governance Headers & Narrowing:** First-class `profileId` / `profileSlug`, `defaultServers`, `defaultTools`, `hideSensitive`, `surface` (`X-SmartMCP-Surface`), `actingUser` (`X-SmartMCP-Acting-User`), and `validationMode` (`X-SmartMCP-Validation-Mode`).
- **Typed Security & Governance Errors:** Deterministic mapping to `SmartMcpRateLimitError`, `SmartMcpApprovalRequiredError`, `SmartMcpAuthRequiredError`, `SmartMcpPolicyDeniedError`, and `SmartMcpToolQuarantinedError`.
- **Connect Links & Server OAuth:** `createConnectLink`, `listConnectLinks`, `getConnectLink`, `waitForConnectLink`, plus `startServerOAuth`, `getServerOAuthStatus`, and `disconnectServerOAuth`.
- **OAuth 2.1 + PKCE + RFC 9207 & Webhooks:** `SmartMcpOAuth` (`discoverAuthMetadata`, `generatePkcePair`, `createAuthorizationRequest`, `validateAuthorizationCallback`, `exchangeAuthorizationCode`, `refreshAccessToken`) and WebCrypto `verifySmartMcpWebhook` (`X-SmartMCP-Signature-256: v1=<hex>`).
- **Drop-In Framework Subpaths:** `@smartmcp/sdk/vercel`, `@smartmcp/sdk/openai`, `@smartmcp/sdk/anthropic`, `@smartmcp/sdk/gemini`, and `@smartmcp/sdk/langchain`.

## Quick Start

```ts
import { SmartMcpClient } from "@smartmcp/sdk";

const client = new SmartMcpClient({
  baseUrl: "https://smartmcp.app",
  apiKey: process.env.SMARTMCP_API_KEY,
  profileSlug: "engineering",
  surface: "api",
  maxRetries: 2,
});

await client.initialize();
const { tools } = await client.listTools({ servers: ["github"] });
const result = await client.callTool("github__list_issues", { state: "open" });
await client.close();
```

## Subpath Framework Adapters

### Vercel AI SDK (`@smartmcp/sdk/vercel`)

```ts
import { jsonSchema, generateText } from "ai";
import { SmartMcpClient } from "@smartmcp/sdk";
import { toVercelAiTools } from "@smartmcp/sdk/vercel";

const client = new SmartMcpClient({
  apiKey: process.env.SMARTMCP_API_KEY,
  profileSlug: "engineering",
});

const tools = await toVercelAiTools(client, {
  jsonSchema,
  servers: ["linear", "github"],
  onApprovalRequired: async (challenge) => ({
    status: "awaiting_human_approval",
    approvalUrl: challenge.approvalUrl,
  }),
});
```

### OpenAI Chat, Responses & Agents SDK (`@smartmcp/sdk/openai`)

```ts
import { SmartMcpClient } from "@smartmcp/sdk";
import {
  toOpenAiTools,
  toOpenAiResponsesTools,
  handleOpenAiToolCall,
  handleOpenAiResponseToolCall,
  toOpenAiAgentsMcpConfig,
} from "@smartmcp/sdk/openai";

const chatTools = await toOpenAiTools(client, { deferTools: true });
const responsesTools = await toOpenAiResponsesTools(client);
const mcpServerConfig = await toOpenAiAgentsMcpConfig(client);
```

### Anthropic Claude (`@smartmcp/sdk/anthropic`)

```ts
import {
  toAnthropicTools,
  handleAnthropicToolUse,
  handleAnthropicMessage,
} from "@smartmcp/sdk/anthropic";

const tools = await toAnthropicTools(client);
const toolResults = await handleAnthropicMessage(client, message);
```

### Google Gemini (`@smartmcp/sdk/gemini`)

```ts
import { toGeminiFunctionDeclarations, handleGeminiFunctionCall } from "@smartmcp/sdk/gemini";

const functionDeclarations = await toGeminiFunctionDeclarations(client);
const responsePart = await handleGeminiFunctionCall(client, call);
```

### LangChain (`@smartmcp/sdk/langchain`)

```ts
import { tool } from "@langchain/core/tools";
import { wrapLangChainTools } from "@smartmcp/sdk/langchain";

const lcTools = await wrapLangChainTools(client, tool);
```

## Connect Links, MRTR Approvals & Control Plane

```ts
// End-user OAuth onboarding via Connect Links
const { connectLink } = await client.createConnectLink({
  profileId: "prof-uuid",
  serverId: "srv-uuid",
  externalUserId: "usr_42",
});
const completed = await client.waitForConnectLink(connectLink.id, {
  timeoutMs: 120_000,
});

// Approvals, Access Requests, Delegation Runs, Triggers, Skills & Analytics
const approvals = await client.listApprovals({ status: "pending" });
if (approvals[0]) {
  const { approval } = await client.decideApproval({
    approvalId: approvals[0].id,
    decision: "approved",
    reason: "Verified change ticket",
  });
  console.log(approval.status);
}
const runs = await client.listDelegationRuns({ profileId: "prof-uuid", limit: 20 });
const roi = await client.getNetRoi({ days: 14 });
const topology = await client.getTopology();
```

## OAuth 2.1 + PKCE & Webhook Verification

```ts
import { SmartMcpOAuth, verifySmartMcpWebhook } from "@smartmcp/sdk";

const meta = await SmartMcpOAuth.discoverAuthMetadata("https://smartmcp.app", "engineering");
const pkce = await SmartMcpOAuth.generatePkcePair();
const authReq = await SmartMcpOAuth.createAuthorizationRequest({
  authorizationEndpoint: meta.authorizationEndpoint,
  clientId: "my-client-id",
  redirectUri: "http://127.0.0.1:8765/callback",
  codeChallenge: pkce.codeChallenge,
  expectedIssuer: meta.issuer,
});
// Verify RFC 9207 `iss` and constant-time CSRF `state` before exchanging the callback code:
SmartMcpOAuth.validateAuthorizationCallback({
  expectedState: authReq.state,
  returnedState: callbackParams.state,
  expectedIssuer: authReq.expectedIssuer,
  returnedIss: callbackParams.iss,
});

const isAuthentic = await verifySmartMcpWebhook({
  rawBody,
  timestamp: req.headers.get("x-smartmcp-timestamp") ?? "",
  nonce: req.headers.get("x-smartmcp-nonce") ?? "",
  signature: req.headers.get("x-smartmcp-signature-256") ?? "",
  signingSecret: process.env.SMARTMCP_WEBHOOK_SECRET!,
});
```

## License

Apache-2.0 — see [LICENSE](./LICENSE).
