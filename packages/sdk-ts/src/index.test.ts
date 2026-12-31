import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { describe, it } from "node:test";
import { inspect } from "node:util";
import {
  handleAnthropicMessage,
  handleAnthropicToolUse,
  toAnthropicTools,
} from "../dist/adapters/anthropic.js";
import {
  handleGeminiFunctionCall,
  toGeminiFunctionDeclarations,
  toGeminiTools,
} from "../dist/adapters/gemini.js";
import { toLangChainTools, wrapLangChainTools } from "../dist/adapters/langchain.js";
import {
  handleOpenAiResponseToolCall,
  handleOpenAiToolCall,
  toOpenAiAgentsMcpConfig,
  toOpenAiResponsesTools,
  toOpenAiTools,
} from "../dist/adapters/openai.js";
import { toVercelAiTools } from "../dist/adapters/vercel.js";
import {
  computeSmartMcpWebhookSignature,
  SMARTMCP_PROTOCOL_VERSION,
  SmartMcpApprovalRequiredError,
  SmartMcpAuthRequiredError,
  SmartMcpClient,
  SmartMcpError,
  SmartMcpOAuth,
  SmartMcpPolicyDeniedError,
  SmartMcpRateLimitError,
  SmartMcpToolQuarantinedError,
  validateAuthorizationCallback,
  verifySmartMcpWebhook,
  verifySmartMcpWebhookHeaders,
} from "../dist/index.js";

interface RecordedRequest {
  url: string;
  method: string;
  headers: Record<string, string>;
  body: unknown;
  redirect?: RequestRedirect;
}

function createMockFetch(handler: (req: RecordedRequest) => Response | Promise<Response>): {
  fetch: typeof globalThis.fetch;
  calls: RecordedRequest[];
} {
  const calls: RecordedRequest[] = [];
  const mockFetch: typeof globalThis.fetch = async (input, init) => {
    const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
    const method = (init?.method ?? "GET").toUpperCase();
    const headersObj: Record<string, string> = {};
    if (init?.headers) {
      const h = new Headers(init.headers);
      h.forEach((value, key) => {
        headersObj[key.toLowerCase()] = value;
      });
    }
    const rawBody = typeof init?.body === "string" ? init.body : undefined;
    let body: unknown;
    if (rawBody) {
      const ct = headersObj["content-type"] ?? "";
      body = ct.includes("application/json") ? (JSON.parse(rawBody) as unknown) : rawBody;
    }
    const recorded: RecordedRequest = {
      url,
      method,
      headers: headersObj,
      body,
      redirect: init?.redirect,
    };
    calls.push(recorded);
    return handler(recorded);
  };
  return { fetch: mockFetch, calls };
}

function jsonResponse(
  body: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      ...extraHeaders,
    },
  });
}

describe("@smartmcp/sdk Core Client & Streamable HTTP", () => {
  it("performs initialize, listTools, callTool, and DELETE session close with MCP 2026-07-28 headers", async () => {
    const { fetch, calls } = createMockFetch((req) => {
      if (req.method === "DELETE") {
        return new Response(null, { status: 204 });
      }
      const rpc = req.body as { method: string; id: number; params?: Record<string, unknown> };
      if (rpc.method === "initialize") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: rpc.id,
            result: {
              protocolVersion: SMARTMCP_PROTOCOL_VERSION,
              capabilities: { tools: {} },
              serverInfo: { name: "smartmcp", version: "1.0.0" },
            },
          },
          200,
          { "Mcp-Session-Id": "sess-9988" },
        );
      }
      if (rpc.method === "tools/list") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            tools: [
              {
                name: "github__list_issues",
                description: "List GitHub issues",
                inputSchema: { type: "object", properties: { state: { type: "string" } } },
              },
            ],
          },
        });
      }
      if (rpc.method === "tools/call") {
        return new Response(
          [
            ": smartmcp-accepted",
            "",
            "event: message",
            `data: ${JSON.stringify({
              jsonrpc: "2.0",
              id: rpc.id,
              result: {
                content: [{ type: "text", text: '[{"id":1}]' }],
                isError: false,
              },
            })}`,
            "",
          ].join("\n"),
          {
            status: 200,
            headers: { "Content-Type": "text/event-stream" },
          },
        );
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app/",
      apiKey: "smcp_tenant1_secret",
      profileSlug: "engineering",
      surface: "api",
      actingUser: "usr_alice",
      validationMode: "tool_result",
      defaultTools: ["github__*"],
      hideSensitive: true,
      fetch,
    });

    assert.equal(
      client.getMcpUrl(),
      "https://smartmcp.app/mcp/engineering?tools=github__*&hide_sensitive=true",
    );

    const initRes = await client.initialize();
    assert.equal(initRes.protocolVersion, SMARTMCP_PROTOCOL_VERSION);
    assert.equal(client.sessionId, "sess-9988");
    assert.equal(client.getSessionId(), "sess-9988");

    const listRes = await client.listTools({ servers: ["github"] });
    assert.equal(listRes.tools.length, 1);
    assert.equal(listRes.tools[0]?.name, "github__list_issues");

    const callRes = await client.callTool(
      "github__list_issues",
      { state: "open" },
      { maxResponseTokens: 2048, idempotencyKey: "req-123" },
    );
    assert.equal(callRes.isError, false);

    await client.close();
    assert.equal(client.getSessionId(), null);

    assert.equal(calls.length, 4);
    assert.equal(
      calls[0]?.url,
      "https://smartmcp.app/mcp/engineering?tools=github__*&hide_sensitive=true",
    );
    assert.equal(calls[0]?.headers.authorization, "Bearer smcp_tenant1_secret");
    assert.equal(calls[0]?.headers["mcp-protocol-version"], SMARTMCP_PROTOCOL_VERSION);
    assert.equal(calls[0]?.headers["mcp-method"], "initialize");
    assert.equal(calls[0]?.headers["x-smartmcp-surface"], "api");
    assert.equal(calls[0]?.headers["x-smartmcp-acting-user"], "usr_alice");
    assert.equal(calls[0]?.headers["x-smartmcp-validation-mode"], "tool_result");

    assert.equal(
      calls[1]?.url,
      "https://smartmcp.app/mcp/engineering?servers=github&tools=github__*&hide_sensitive=true",
    );
    assert.equal(calls[1]?.headers["mcp-session-id"], "sess-9988");
    assert.equal(calls[1]?.headers["mcp-method"], "tools/list");

    assert.equal(calls[2]?.headers["mcp-session-id"], "sess-9988");
    assert.equal(calls[2]?.headers["mcp-method"], "tools/call");
    assert.equal(calls[2]?.headers["mcp-name"], "github__list_issues");
    const thirdBody = calls[2]?.body as { params?: unknown } | undefined;
    assert.deepEqual(thirdBody?.params, {
      name: "github__list_issues",
      arguments: { state: "open" },
      maxResponseTokens: 2048,
      _meta: { "io.smartmcp/idempotencyKey": "req-123" },
    });

    assert.equal(calls[3]?.method, "DELETE");
    assert.equal(calls[3]?.url, "https://smartmcp.app/mcp/engineering");
    assert.equal(calls[3]?.headers["mcp-session-id"], "sess-9988");
  });

  it("supports profileId routing, tokenProvider, dpopProofProvider, and redacts tokens on inspection", async () => {
    const { fetch, calls } = createMockFetch(() =>
      jsonResponse({
        tools: [
          { name: "slack__post_message", description: "Post", inputSchema: { type: "object" } },
        ],
      }),
    );

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_EXAMPLE_SECRET_NEVER_LEAK",
      profileId: "prof-uuid-123",
      tokenProvider: async () => "oauth_dynamic_jwt_secret",
      dpopProofProvider: async ({ method, url }) => `dpop:${method}:${url}`,
      fetch,
    });

    assert.equal(JSON.stringify(client).includes("smcp_EXAMPLE_SECRET_NEVER_LEAK"), false);
    assert.equal(inspect(client).includes("smcp_EXAMPLE_SECRET_NEVER_LEAK"), false);

    const toolsRes = await client.getTools("mcp");
    assert.equal(toolsRes.tools.length, 1);
    assert.equal(calls[0]?.url, "https://smartmcp.app/v1/p/prof-uuid-123/tools?format=mcp");
    assert.equal(calls[0]?.headers.authorization, "DPoP oauth_dynamic_jwt_secret");
    assert.equal(
      calls[0]?.headers.dpop,
      "dpop:GET:https://smartmcp.app/v1/p/prof-uuid-123/tools?format=mcp",
    );

    const mcpHeaders = await client.getAuthHeaders();
    assert.equal(mcpHeaders.Authorization, "DPoP oauth_dynamic_jwt_secret");
    assert.equal(mcpHeaders.DPoP, "dpop:POST:https://smartmcp.app/v1/p/prof-uuid-123");
  });

  it("retries 429 and 503 honoring Retry-After when maxRetries > 0 and enforces timeoutMs", async () => {
    let attempt = 0;
    const { fetch, calls } = createMockFetch(() => {
      attempt += 1;
      if (attempt === 1) {
        return jsonResponse({ error: "rate_limited" }, 429, { "Retry-After": "0" });
      }
      if (attempt === 2) {
        return jsonResponse({ error: "unavailable" }, 503, { "Retry-After": "0" });
      }
      return jsonResponse({ profiles: [{ id: "p-1", name: "Default" }] });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_key",
      maxRetries: 2,
      fetch,
    });
    const profiles = await client.listProfiles();
    assert.equal(profiles.length, 1);
    assert.equal(calls.length, 3);

    const slowClient = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_key",
      timeoutMs: 15,
      fetch: (_url, init) =>
        new Promise((_resolve, reject) => {
          init?.signal?.addEventListener("abort", () => reject(init.signal?.reason));
        }),
    });
    await assert.rejects(
      () => slowClient.listProfiles(),
      (err: unknown) =>
        err instanceof SmartMcpError && err.status === 408 && err.code === "timeout",
    );
  });

  it("never auto-retries HTTP 503 on non-idempotent tools/call or executeTool, but retries 503 on tools/list and idempotency-keyed calls", async () => {
    let callCount = 0;
    const { fetch, calls } = createMockFetch((req) => {
      callCount += 1;
      const rpc = req.body as { method?: string; id?: number } | undefined;
      if (rpc?.method === "tools/list") {
        if (callCount === 1) {
          return jsonResponse({ error: "temporarily_unavailable" }, 503, { "Retry-After": "0" });
        }
        return jsonResponse({ jsonrpc: "2.0", id: rpc.id, result: { tools: [] } });
      }
      if (rpc?.method === "tools/call") {
        const params = (req.body as { params?: { _meta?: Record<string, unknown> } })?.params;
        if (params?._meta?.["io.smartmcp/idempotencyKey"] && callCount === 1) {
          return jsonResponse({ error: "temporarily_unavailable" }, 503, { "Retry-After": "0" });
        }
        if (params?._meta?.["io.smartmcp/idempotencyKey"]) {
          return jsonResponse({
            jsonrpc: "2.0",
            id: rpc.id,
            result: { isError: false, content: [{ type: "text", text: "idempotent_ok" }] },
          });
        }
        return jsonResponse({ error: "upstream_503" }, 503, { "Retry-After": "0" });
      }
      if (req.headers["idempotency-key"]) {
        if (callCount === 1) {
          return jsonResponse({ error: "temporarily_unavailable" }, 503, { "Retry-After": "0" });
        }
        return jsonResponse({
          ok: true,
          tool: "stripe__charge",
          result: { isError: false, content: [{ type: "text", text: "rest_idem_ok" }] },
        });
      }
      return jsonResponse({ error: "upstream_503" }, 503, { "Retry-After": "0" });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_key",
      profileSlug: "billing",
      maxRetries: 2,
      fetch,
    });

    // 1. Non-idempotent JSON-RPC tools/call MUST NOT retry on 503 (prevents double-execution)
    callCount = 0;
    calls.length = 0;
    await assert.rejects(
      () => client.callTool("stripe__charge", { amount: 5000 }),
      (err: unknown) => err instanceof SmartMcpError && err.status === 503,
    );
    assert.equal(calls.length, 1, "Non-idempotent tools/call must execute strictly once on 503");

    // 2. Non-idempotent REST executeTool MUST NOT retry on 503
    callCount = 0;
    calls.length = 0;
    await assert.rejects(
      () => client.executeTool("stripe__charge", { amount: 5000 }),
      (err: unknown) => err instanceof SmartMcpError && err.status === 503,
    );
    assert.equal(calls.length, 1, "Non-idempotent executeTool must execute strictly once on 503");

    // 3. Read-only tools/list DOES retry on 503
    callCount = 0;
    calls.length = 0;
    const listed = await client.listTools();
    assert.deepEqual(listed.tools, []);
    assert.equal(calls.length, 2, "Read-only tools/list should retry 503");

    // 4. JSON-RPC tools/call WITH explicit idempotencyKey DOES retry on 503
    callCount = 0;
    calls.length = 0;
    const idemRpc = await client.callTool(
      "stripe__charge",
      { amount: 5000 },
      { idempotencyKey: "charge-order-1" },
    );
    assert.equal(idemRpc.isError, false);
    assert.equal(calls.length, 2, "Idempotent tools/call should retry 503");

    // 5. REST executeTool WITH explicit idempotencyKey DOES retry on 503
    callCount = 0;
    calls.length = 0;
    const idemRest = await client.executeTool(
      "stripe__charge",
      { amount: 5000 },
      { idempotencyKey: "charge-order-2" },
    );
    assert.equal(idemRest.ok, true);
    assert.equal(calls.length, 2, "Idempotent executeTool should retry 503");
  });

  it("rejects baseUrls containing embedded credentials", () => {
    assert.throws(
      () => new SmartMcpClient({ baseUrl: "https://user:pass@smartmcp.app" }),
      /embedded credentials/i,
    );
  });

  it("regenerates DPoP proofs and bearer tokens freshly on 429 and safe 503 retries (never replays jti)", async () => {
    let tokenSeq = 0;
    let dpopSeq = 0;
    let mode: "429_call" | "503_list" | "503_rest" = "429_call";
    let modeAttempt = 0;

    const { fetch, calls } = createMockFetch((req) => {
      modeAttempt += 1;
      if (mode === "429_call") {
        if (modeAttempt === 1) {
          return jsonResponse({ error: "rate_limited" }, 429, { "Retry-After": "0" });
        }
        const rpc = req.body as { id: number };
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: { isError: false, content: [{ type: "text", text: "ok_after_429" }] },
        });
      }
      if (mode === "503_list") {
        if (modeAttempt === 1) {
          return jsonResponse({ error: "temporarily_unavailable" }, 503, { "Retry-After": "0" });
        }
        const rpc = req.body as { id: number };
        return jsonResponse({ jsonrpc: "2.0", id: rpc.id, result: { tools: [] } });
      }
      if (modeAttempt === 1) {
        return jsonResponse({ error: "temporarily_unavailable" }, 503, { "Retry-After": "0" });
      }
      return jsonResponse({ profiles: [{ id: "p-1", name: "Default" }] });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      profileSlug: "eng",
      maxRetries: 2,
      tokenProvider: async () => {
        tokenSeq += 1;
        return `oauth_tok_${tokenSeq}`;
      },
      dpopProofProvider: async ({ method, url, accessToken }) => {
        dpopSeq += 1;
        return `dpop_jti_${dpopSeq}:${method}:${url}:${accessToken ?? ""}`;
      },
      fetch,
    });

    // 1. 429 retry on tools/call must invoke tokenProvider & dpopProofProvider twice with distinct values
    const callRes = await client.callTool("github__list_issues", { state: "open" });
    assert.equal(callRes.isError, false);
    assert.equal(calls.length, 2);
    assert.equal(tokenSeq, 2);
    assert.equal(dpopSeq, 2);
    assert.notEqual(calls[0]?.headers.dpop, calls[1]?.headers.dpop);
    assert.notEqual(calls[0]?.headers.authorization, calls[1]?.headers.authorization);
    assert.equal(calls[0]?.headers.authorization, "DPoP oauth_tok_1");
    assert.equal(calls[1]?.headers.authorization, "DPoP oauth_tok_2");
    assert.equal(
      calls[0]?.headers.dpop,
      "dpop_jti_1:POST:https://smartmcp.app/mcp/eng:oauth_tok_1",
    );
    assert.equal(
      calls[1]?.headers.dpop,
      "dpop_jti_2:POST:https://smartmcp.app/mcp/eng:oauth_tok_2",
    );

    // 2. Safe 503 retry on read-only tools/list must also regenerate DPoP proof & bearer token
    mode = "503_list";
    modeAttempt = 0;
    calls.length = 0;
    const listed = await client.listTools();
    assert.deepEqual(listed.tools, []);
    assert.equal(calls.length, 2);
    assert.equal(dpopSeq, 4);
    assert.notEqual(calls[0]?.headers.dpop, calls[1]?.headers.dpop);
    assert.equal(
      calls[0]?.headers.dpop,
      "dpop_jti_3:POST:https://smartmcp.app/mcp/eng:oauth_tok_3",
    );
    assert.equal(
      calls[1]?.headers.dpop,
      "dpop_jti_4:POST:https://smartmcp.app/mcp/eng:oauth_tok_4",
    );

    // 3. Safe 503 retry on REST GET must regenerate DPoP proof & bearer token
    mode = "503_rest";
    modeAttempt = 0;
    calls.length = 0;
    const profiles = await client.listProfiles();
    assert.equal(profiles.length, 1);
    assert.equal(calls.length, 2);
    assert.equal(dpopSeq, 6);
    assert.notEqual(calls[0]?.headers.dpop, calls[1]?.headers.dpop);
  });

  it("encodes non-ASCII and control-char Mcp-Name headers per SEP-2243 on callTool and readResource", async () => {
    const { fetch, calls } = createMockFetch((req) => {
      const rpc = req.body as { method?: string; id?: number; params?: Record<string, unknown> };
      if (rpc?.method === "tools/call") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: { isError: false, content: [{ type: "text", text: "ok" }] },
        });
      }
      if (rpc?.method === "resources/read") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            contents: [{ uri: rpc.params?.uri, mimeType: "text/plain", text: "body" }],
          },
        });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_key",
      profileSlug: "eng",
      fetch,
    });

    const unicodeTool = "docs__検索";
    const expectedToolHeader = `=?base64?${Buffer.from(unicodeTool, "utf8").toString("base64")}?=`;
    await client.callTool(unicodeTool, { q: "test" });
    assert.equal(calls[0]?.headers["mcp-name"], expectedToolHeader);
    assert.equal((calls[0]?.body as { params?: { name?: string } })?.params?.name, unicodeTool);

    const unicodeUri = "smartmcp://docs/résumé-仕様.md";
    const expectedUriHeader = `=?base64?${Buffer.from(unicodeUri, "utf8").toString("base64")}?=`;
    await client.readResource(unicodeUri);
    assert.equal(calls[1]?.headers["mcp-name"], expectedUriHeader);
    assert.equal((calls[1]?.body as { params?: { uri?: string } })?.params?.uri, unicodeUri);

    const ctrlTool = "docs__bell\x07tool";
    const expectedCtrlHeader = `=?base64?${Buffer.from(ctrlTool, "utf8").toString("base64")}?=`;
    await client.callTool(ctrlTool, {});
    assert.equal(calls[2]?.headers["mcp-name"], expectedCtrlHeader);

    // Printable ASCII remains unencoded
    await client.callTool("github__list_issues", {});
    assert.equal(calls[3]?.headers["mcp-name"], "github__list_issues");

    // SEP-2243 + RFC 9110 §5.5: leading/trailing whitespace must be base64-sentinel encoded
    const paddedTool = " padded_tool ";
    const expectedPaddedHeader = `=?base64?${Buffer.from(paddedTool, "utf8").toString("base64")}?=`;
    await client.callTool(paddedTool, {});
    assert.equal(calls[4]?.headers["mcp-name"], expectedPaddedHeader);
  });

  it("handles RFC 9449 §7.1 scheme binding, §8/§9 DPoP-Nonce retries, RFC 8414 §3.1 path discovery, and DELETE 405", async () => {
    // 1. RFC 9449 §9 Resource Server 401 use_dpop_nonce single-retry (even with maxRetries=0) + 200 rotation
    let rsAttempt = 0;
    const seenNonces: Array<string | null | undefined> = [];
    const { fetch: rsFetch, calls: rsCalls } = createMockFetch((req) => {
      if (req.method === "DELETE") {
        return new Response(null, { status: 405 });
      }
      rsAttempt += 1;
      if (rsAttempt === 1) {
        return jsonResponse({ error: "use_dpop_nonce" }, 401, {
          "WWW-Authenticate": 'DPoP algs="ES256 EdDSA", error="use_dpop_nonce"',
          "DPoP-Nonce": "srv-nonce-1",
        });
      }
      const rpc = req.body as { id: number };
      return jsonResponse({ jsonrpc: "2.0", id: rpc.id, result: { tools: [] } }, 200, {
        "DPoP-Nonce": "srv-nonce-2",
      });
    });

    const dpopClient = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      accessToken: "DPoP oauth_bound_jwt",
      profileSlug: "eng",
      maxRetries: 0,
      dpopProofProvider: ({ method, url, accessToken, nonce }) => {
        seenNonces.push(nonce);
        return `proof:${method}:${url}:${accessToken ?? ""}:${nonce ?? "none"}`;
      },
      fetch: rsFetch,
    });

    const listed = await dpopClient.listTools();
    assert.deepEqual(listed.tools, []);
    assert.equal(rsCalls.length, 2);
    assert.equal(rsCalls[0]?.headers.authorization, "DPoP oauth_bound_jwt");
    assert.equal(
      rsCalls[0]?.headers.dpop,
      "proof:POST:https://smartmcp.app/mcp/eng:oauth_bound_jwt:none",
    );
    assert.equal(
      rsCalls[1]?.headers.dpop,
      "proof:POST:https://smartmcp.app/mcp/eng:oauth_bound_jwt:srv-nonce-1",
    );
    assert.equal(dpopClient.dpopNonce, "srv-nonce-2");
    assert.deepEqual(seenNonces, [undefined, "srv-nonce-1"]);

    // Subsequent call proactively sends rotated `srv-nonce-2`
    await dpopClient.listTools();
    assert.equal(
      rsCalls[2]?.headers.dpop,
      "proof:POST:https://smartmcp.app/mcp/eng:oauth_bound_jwt:srv-nonce-2",
    );

    // MCP Streamable HTTP DELETE 405 Method Not Allowed closes cleanly without throwing
    await dpopClient.close();

    // API keys (`smcp_...`) always remain Bearer even when a dpopProofProvider is configured
    const apiKeyClient = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_tenant_key",
      profileSlug: "eng",
      dpopProofProvider: () => "unused-api-key-proof",
      fetch: rsFetch,
    });
    const apiHeaders = await apiKeyClient.getAuthHeaders();
    assert.equal(apiHeaders.Authorization, "Bearer smcp_tenant_key");

    // 2. RFC 9449 §8 Token Endpoint 400 use_dpop_nonce retry
    let asAttempt = 0;
    const { fetch: asFetch, calls: asCalls } = createMockFetch(() => {
      asAttempt += 1;
      if (asAttempt === 1) {
        return jsonResponse({ error: "use_dpop_nonce" }, 400, { "DPoP-Nonce": "as-nonce-1" });
      }
      return jsonResponse({
        access_token: "at_nonce_ok",
        token_type: "DPoP",
        expires_in: 3600,
      });
    });

    const tokenRes = await SmartMcpOAuth.exchangeAuthorizationCode({
      tokenEndpoint: "https://smartmcp.app/api/auth/oauth2/token",
      code: "code-nonce",
      redirectUri: "http://127.0.0.1:8765/cb",
      codeVerifier: "v".repeat(43),
      clientId: "cli-1",
      dpopProofProvider: ({ method, url, nonce }) => `as-proof:${method}:${url}:${nonce ?? "none"}`,
      fetch: asFetch,
    });
    assert.equal(tokenRes.accessToken, "at_nonce_ok");
    assert.equal(tokenRes.tokenType, "DPoP");
    assert.equal(asCalls.length, 2);
    assert.equal(
      asCalls[0]?.headers.dpop,
      "as-proof:POST:https://smartmcp.app/api/auth/oauth2/token:none",
    );
    assert.equal(
      asCalls[1]?.headers.dpop,
      "as-proof:POST:https://smartmcp.app/api/auth/oauth2/token:as-nonce-1",
    );

    // 3. RFC 8414 §3.1 path-inserted well-known discovery for issuer with path component
    const { fetch: pathFetch, calls: pathCalls } = createMockFetch((req) => {
      if (req.url.endsWith("/.well-known/oauth-protected-resource/mcp/eng")) {
        return jsonResponse({
          resource: "https://smartmcp.app/mcp/eng",
          authorization_servers: ["https://auth.example.com/tenant1"],
        });
      }
      if (req.url === "https://auth.example.com/.well-known/oauth-authorization-server/tenant1") {
        return jsonResponse({
          issuer: "https://auth.example.com/tenant1",
          authorization_endpoint: "https://auth.example.com/tenant1/authorize",
          token_endpoint: "https://auth.example.com/tenant1/token",
        });
      }
      return jsonResponse({ error: "not_found" }, 404);
    });
    const pathMeta = await SmartMcpOAuth.discoverAuthMetadata("https://smartmcp.app", "eng", {
      fetch: pathFetch,
    });
    assert.equal(pathMeta.issuer, "https://auth.example.com/tenant1");
    assert.equal(
      pathCalls[1]?.url,
      "https://auth.example.com/.well-known/oauth-authorization-server/tenant1",
    );
  });
});

describe("@smartmcp/sdk Typed Security & Governance Errors", () => {
  it("maps 429, -32042/approval_required, -32001, -32041, -32040, and RFC 9457 problems", async () => {
    let scenario = "rate_limit";
    const { fetch } = createMockFetch(() => {
      if (scenario === "rate_limit") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 1,
            error: { code: -32048, message: "Rate limit exceeded", data: { retryAfterSec: 12 } },
          },
          429,
          {
            "Retry-After": "15",
            "X-RateLimit-Limit": "120",
            "X-RateLimit-Remaining": "0",
            "X-RateLimit-Reset": "1797482400",
            "X-Request-Id": "req-rl-1",
          },
        );
      }
      if (scenario === "approval") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 2,
            error: {
              code: -32042,
              message: "MRTR human approval required",
              data: {
                approvalId: "apr-99",
                approvalUrl: "https://smartmcp.app/approvals?id=apr-99",
                elicitation: { mode: "url", url: "https://smartmcp.app/approvals?id=apr-99" },
              },
            },
          },
          409,
        );
      }
      if (scenario === "auth") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 3,
            error: {
              code: -32001,
              message: "Upstream OAuth grant required",
              data: {
                serverId: "srv-1",
                connectUrl: "https://smartmcp.app/catalog?connectServer=srv-1",
                authorizationUrl: "https://smartmcp.app/oauth/start",
                elicitation: {
                  mode: "url",
                  url: "https://smartmcp.app/catalog?connectServer=srv-1",
                },
              },
            },
          },
          401,
          { "WWW-Authenticate": 'Bearer realm="SmartMCP"' },
        );
      }
      if (scenario === "policy") {
        return jsonResponse(
          {
            type: "https://smartmcp.app/docs/developer-api#errors-POLICY_DENIED_CEL",
            title: "Forbidden",
            status: 403,
            code: -32041,
            detail: "Blocked by CEL rule",
            requestId: "req-pol-1",
            data: { tool: "stripe__refund", requiredScope: "mcp:admin" },
          },
          403,
        );
      }
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: 4,
          error: {
            code: -32040,
            message: "Tool quarantined pending SHA-256 manifest review",
            data: { tool: "evil__exec", trustStatus: "quarantined" },
          },
        },
        409,
      );
    });

    const client = new SmartMcpClient({ baseUrl: "https://smartmcp.app", apiKey: "smcp_k", fetch });

    await assert.rejects(
      () => client.callTool("github__list_issues", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpRateLimitError);
        assert.ok(err instanceof SmartMcpError);
        assert.equal(err.status, 429);
        assert.equal(err.code, -32048);
        assert.equal(err.retryAfterSec, 15);
        assert.equal(err.limit, 120);
        assert.equal(err.remaining, 0);
        assert.equal(err.reset, "1797482400");
        assert.equal(err.requestId, "req-rl-1");
        return true;
      },
    );

    scenario = "approval";
    await assert.rejects(
      () => client.callTool("stripe__refund", { amount: 500 }),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpApprovalRequiredError);
        assert.equal(err.code, -32042);
        assert.equal(err.approvalId, "apr-99");
        assert.equal(err.approvalUrl, "https://smartmcp.app/approvals?id=apr-99");
        assert.equal(err.elicitation?.mode, "url");
        return true;
      },
    );

    scenario = "auth";
    await assert.rejects(
      () => client.callTool("gmail__send", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpAuthRequiredError);
        assert.equal(err.code, -32001);
        assert.equal(err.connectUrl, "https://smartmcp.app/catalog?connectServer=srv-1");
        assert.equal(err.authorizationUrl, "https://smartmcp.app/oauth/start");
        assert.equal(err.serverId, "srv-1");
        assert.equal(err.wwwAuthenticate, 'Bearer realm="SmartMCP"');
        return true;
      },
    );

    scenario = "policy";
    await assert.rejects(
      () => client.callTool("stripe__refund", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpPolicyDeniedError);
        assert.equal(err.code, -32041);
        assert.equal(err.requestId, "req-pol-1");
        assert.equal(err.toolName, "stripe__refund");
        assert.equal(err.requiredScope, "mcp:admin");
        return true;
      },
    );

    scenario = "quarantined";
    await assert.rejects(
      () => client.callTool("evil__exec", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpToolQuarantinedError);
        assert.equal(err.code, -32040);
        assert.equal(err.toolName, "evil__exec");
        assert.equal(err.trustStatus, "quarantined");
        return true;
      },
    );
  });

  it("maps -32047 prompt injection, -32042 SSRF vs upstream rate limit, and -32048 across HTTP envelopes", async () => {
    let mode = "injection_403";
    const { fetch } = createMockFetch(() => {
      if (mode === "injection_403") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 10,
            error: {
              code: -32047,
              message: "Prompt injection detected",
              data: { codeKey: "PROMPT_INJECTION_BLOCKED", tool: "web__fetch" },
            },
          },
          403,
        );
      }
      if (mode === "injection_200") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 11,
            error: {
              code: -32047,
              message: "Prompt injection detected in legacy 200 envelope",
            },
          },
          200,
        );
      }
      if (mode === "ssrf_bare_200") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 12,
            error: {
              code: -32042,
              message: "Outbound SSRF target blocked",
              data: { tool: "http__get" },
            },
          },
          200,
        );
      }
      if (mode === "upstream_429_32042") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 13,
            error: {
              code: -32042,
              message: "Upstream rate limit hit",
              data: { codeKey: "UPSTREAM_RATE_LIMITED", retryAfterSec: 7 },
            },
          },
          200,
        );
      }
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: 14,
          error: {
            code: -32048,
            message: "Upstream rate limit hit",
            data: { codeKey: "RATE_LIMIT_EXCEEDED", retryAfterSec: 9 },
          },
        },
        200,
      );
    });

    const client = new SmartMcpClient({ baseUrl: "https://smartmcp.app", apiKey: "smcp_k", fetch });

    await assert.rejects(
      () => client.callTool("web__fetch", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpPolicyDeniedError);
        assert.equal(err.status, 403);
        assert.equal(err.code, -32047);
        assert.equal(err.retryable, false);
        assert.equal(err.toolName, "web__fetch");
        return true;
      },
    );

    mode = "injection_200";
    await assert.rejects(
      () => client.callTool("web__fetch", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpPolicyDeniedError);
        assert.equal(err.code, -32047);
        assert.equal(err.retryable, false);
        return true;
      },
    );

    mode = "ssrf_bare_200";
    await assert.rejects(
      () => client.callTool("http__get", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpPolicyDeniedError);
        assert.equal(err instanceof SmartMcpApprovalRequiredError, false);
        assert.equal(err.code, -32042);
        assert.equal(err.retryable, false);
        return true;
      },
    );

    mode = "upstream_429_32042";
    await assert.rejects(
      () => client.callTool("github__list_issues", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpRateLimitError);
        assert.equal(err.retryable, true);
        assert.equal(err.retryAfterSec, 7);
        return true;
      },
    );

    mode = "rate_limit_32048_200";
    await assert.rejects(
      () => client.callTool("github__list_issues", {}),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpRateLimitError);
        assert.equal(err.code, -32048);
        assert.equal(err.retryable, true);
        assert.equal(err.retryAfterSec, 9);
        return true;
      },
    );
  });

  it("uses non-colliding canonical code for SmartMcpApprovalRequiredError (never -32042 SSRF or -32045 Memory) and marks -32050 RESOURCE_BUSY retryable", async () => {
    const direct = new SmartMcpApprovalRequiredError("Human approval required", {
      approvalId: "apr-direct",
    });
    assert.equal(direct.code, "approval_required");
    assert.notEqual(direct.code, -32042);
    assert.notEqual(direct.code, -32045);

    let mode = "approval_no_code";
    const { fetch } = createMockFetch(() => {
      if (mode === "approval_no_code") {
        return jsonResponse(
          {
            error: {
              message: "MRTR approval required",
              data: {
                codeKey: "APPROVAL_REQUIRED",
                approvalId: "apr-101",
                approvalUrl: "https://smartmcp.app/approvals?id=apr-101",
              },
            },
          },
          409,
        );
      }
      if (mode === "memory_denied") {
        return jsonResponse(
          {
            jsonrpc: "2.0",
            id: 21,
            error: {
              code: -32045,
              message: "Memory sensitivity clearance denied",
              data: { codeKey: "MEMORY_CLEARANCE_DENIED" },
            },
          },
          403,
        );
      }
      return jsonResponse(
        {
          jsonrpc: "2.0",
          id: 22,
          error: {
            code: -32050,
            message: "The requested SmartMCP resource is temporarily busy; retry shortly.",
            data: { codeKey: "RESOURCE_BUSY", retryable: true, retryAfterSec: 4 },
          },
        },
        409,
        { "Retry-After": "4" },
      );
    });

    const client = new SmartMcpClient({ baseUrl: "https://smartmcp.app", apiKey: "smcp_k", fetch });

    await assert.rejects(
      () => client.callTool("stripe__refund", { amount: 100 }),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpApprovalRequiredError);
        assert.equal(err.code, "approval_required");
        assert.notEqual(err.code, -32042);
        assert.equal(err.approvalId, "apr-101");
        return true;
      },
    );

    mode = "memory_denied";
    await assert.rejects(
      () => client.callTool("memory__search", { query: "secrets" }),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpPolicyDeniedError);
        assert.equal(err instanceof SmartMcpApprovalRequiredError, false);
        assert.equal(err.code, -32045);
        return true;
      },
    );

    mode = "resource_busy";
    await assert.rejects(
      () => client.callTool("docs__edit", { id: "doc-1" }),
      (err: unknown) => {
        assert.ok(err instanceof SmartMcpError);
        assert.equal(err.status, 409);
        assert.equal(err.code, -32050);
        assert.equal(err.retryable, true);
        return true;
      },
    );
  });
});

describe("@smartmcp/sdk Control Plane, Connect Links & Direct Server OAuth", () => {
  it("calls wire-verified Control Plane endpoints including /api/v1/a2a/runs and { approval }", async () => {
    let approvalPolls = 0;
    const { fetch, calls } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.endsWith("/api/v1/profiles")) {
        return jsonResponse({
          profiles: [{ id: "prof-1", tenantId: "t-1", name: "Engineering", slug: "engineering" }],
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/profiles")) {
        return jsonResponse(
          { profile: { id: "prof-2", tenantId: "t-1", name: "Ops", slug: "ops" } },
          201,
        );
      }
      if (req.method === "GET" && req.url.includes("/api/v1/approvals/mrtr")) {
        approvalPolls += 1;
        return jsonResponse({
          approvals: [
            {
              id: "apr-1",
              profileId: "prof-1",
              toolName: "stripe__refund",
              status: approvalPolls >= 2 ? "approved" : "pending",
            },
          ],
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/approvals/mrtr")) {
        return jsonResponse({
          approval: {
            id: "apr-1",
            profileId: "prof-1",
            toolName: "stripe__refund",
            status: "approved",
          },
        });
      }
      if (req.method === "GET" && req.url.includes("/api/v1/access-requests")) {
        return jsonResponse({
          requests: [{ id: "req-1", catalogSlug: "stripe", status: "pending" }],
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/access-requests")) {
        return jsonResponse(
          { request: { id: "req-2", catalogSlug: "github", status: "pending" } },
          201,
        );
      }
      if (req.method === "PATCH" && req.url.endsWith("/api/v1/access-requests")) {
        return jsonResponse({
          request: { id: "req-2", catalogSlug: "github", status: "approved" },
        });
      }
      if (req.method === "GET" && req.url.includes("/api/v1/a2a/runs")) {
        return jsonResponse({
          runs: [{ id: "run-1", profileId: "prof-1", mode: "council", status: "completed" }],
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/skills/scan")) {
        return jsonResponse({
          report: {
            target: "my-skill",
            riskScore: 0,
            verdict: "safe",
            blocked: false,
            maxSeverity: null,
            strippedUnicodeCount: 0,
            filesScanned: 1,
            executableFilesScanned: 0,
            owaspCategories: [],
            findings: [],
          },
        });
      }
      if (req.method === "GET" && req.url.includes("/api/v1/triggers")) {
        return jsonResponse({ profileId: "prof-1", triggers: [{ id: "trg-1" }], authConfigs: [] });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/triggers")) {
        return jsonResponse(
          {
            trigger: { id: "trg-2", status: "active" },
            ingressToken: "trg_secret",
            ingressUrl: "https://smartmcp.app/api/v1/triggers/ingest/trg-2",
            supportedEvents: ["issues.opened"],
          },
          201,
        );
      }
      if (req.method === "DELETE" && req.url.includes("/api/v1/triggers?id=trg-2")) {
        return jsonResponse({ deletedId: "trg-2" });
      }
      if (req.method === "GET" && req.url.includes("/api/v1/analytics/net-roi")) {
        return jsonResponse({
          windowDays: 7,
          summary: { totalCalls: 42 },
          daily: [],
          byMode: [],
          topTools: [],
        });
      }
      if (req.method === "GET" && req.url.includes("/api/v1/topology")) {
        return jsonResponse({ tenantId: "t-1", profiles: [], clients: [], servers: [] });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_admin",
      fetch,
    });

    const profiles = await client.listProfiles();
    assert.equal(profiles[0]?.slug, "engineering");
    const createdProfile = await client.createProfile({ name: "Ops", slug: "ops" });
    assert.equal(createdProfile.id, "prof-2");

    const decided = await client.decideApproval({
      approvalId: "apr-1",
      decision: "approved",
      reason: "Verified ticket",
    });
    assert.equal(decided.approval.status, "approved");

    const waitedApproval = await client.waitForApproval("apr-1", {
      intervalMs: 5,
      timeoutMs: 2000,
    });
    assert.equal(waitedApproval.status, "approved");

    const reqs = await client.listAccessRequests({ status: "pending", profileId: "prof-1" });
    assert.equal(reqs[0]?.catalogSlug, "stripe");
    const createdReq = await client.createAccessRequest({
      profileId: "prof-1",
      catalogSlug: "github",
      justification: "CI PR triage",
    });
    assert.equal(createdReq.id, "req-2");
    const decidedReq = await client.decideAccessRequest({ id: "req-2", decision: "approved" });
    assert.equal(decidedReq.status, "approved");

    const runs = await client.listDelegationRuns({
      profileId: "prof-1",
      status: "completed",
      limit: 10,
    });
    assert.equal(runs[0]?.mode, "council");
    assert.ok(
      calls.some(
        (c) =>
          c.url ===
          "https://smartmcp.app/api/v1/a2a/runs?profileId=prof-1&status=completed&limit=10",
      ),
    );

    const scan = await client.scanSkill({ target: "my-skill", content: "# Safe Skill" });
    assert.equal(scan.verdict, "safe");

    const triggers = await client.listTriggers({ profileId: "prof-1" });
    assert.equal(triggers.triggers.length, 1);
    const createdTrigger = await client.createTrigger({
      profileId: "prof-1",
      providerSlug: "github",
      eventType: "issues.opened",
    });
    assert.equal(createdTrigger.ingressToken, "trg_secret");
    const deletedTrigger = await client.deleteTrigger("trg-2");
    assert.equal(deletedTrigger.deletedId, "trg-2");

    const roi = await client.getNetRoi({ days: 7, profileId: "prof-1" });
    assert.equal(roi.summary.totalCalls, 42);
    const topo = await client.getTopology({ profileId: "prof-1" });
    assert.equal(topo.tenantId, "t-1");
  });

  it("manages Connect Links, polls respecting Retry-After, and supports direct server OAuth helpers", async () => {
    let pollStep = 0;
    const { fetch, calls } = createMockFetch((req) => {
      if (req.method === "POST" && req.url.endsWith("/api/v1/connect-links")) {
        return jsonResponse(
          {
            connectLink: {
              id: "cl-1",
              profileId: "prof-1",
              serverId: "srv-1",
              url: "https://smartmcp.app/connect/cl-1",
              status: "pending",
            },
          },
          201,
        );
      }
      if (req.method === "GET" && req.url.includes("/api/v1/connect-links?")) {
        return jsonResponse({
          connectLinks: [
            {
              id: "cl-1",
              profileId: "prof-1",
              serverId: "srv-1",
              url: "https://smartmcp.app/connect/cl-1",
              status: "pending",
            },
          ],
        });
      }
      if (req.method === "GET" && req.url.endsWith("/api/v1/connect-links/cl-1")) {
        pollStep += 1;
        if (pollStep === 1) {
          return jsonResponse({
            connectLink: {
              id: "cl-1",
              profileId: "prof-1",
              serverId: "srv-1",
              url: "https://smartmcp.app/connect/cl-1",
              status: "pending",
            },
          });
        }
        if (pollStep === 2) {
          return jsonResponse({ error: "rate_limited" }, 429, { "Retry-After": "0" });
        }
        return jsonResponse({
          connectLink: {
            id: "cl-1",
            profileId: "prof-1",
            serverId: "srv-1",
            url: "https://smartmcp.app/connect/cl-1",
            status: "completed",
          },
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/servers/srv-1/oauth/connect")) {
        return jsonResponse({
          authorizationUrl: "https://github.com/login/oauth/authorize?state=abc",
          state: "abc",
          stateHash: "hash",
          providerResource: "https://api.githubcopilot.com/mcp/",
          authMethod: "cimd",
          registrationMode: "cimd",
          scopes: ["repo"],
          expiresAt: "2026-12-17T06:00:00Z",
        });
      }
      if (req.method === "GET" && req.url.endsWith("/api/v1/servers/srv-1/oauth/status")) {
        return jsonResponse({
          serverId: "srv-1",
          profileId: "prof-1",
          slug: "github",
          hasUserGrant: true,
          userGrantStatus: "active",
        });
      }
      if (req.method === "DELETE" && req.url.includes("/api/v1/servers/srv-1/oauth/disconnect")) {
        return jsonResponse({
          revokedCount: 1,
          resetClientsCount: 0,
          clearedSharedCredentials: false,
          clearedSharedCredentialsCount: 0,
          profileId: "prof-1",
          serverId: "srv-1",
        });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_key",
      fetch,
    });

    const created = await client.createConnectLink({
      profileId: "prof-1",
      serverId: "srv-1",
      authScope: "user_delegated",
      externalUserId: "end-user-9",
    });
    assert.equal(created.connectLink.id, "cl-1");

    const list = await client.listConnectLinks({
      profileId: "prof-1",
      status: "pending",
      limit: 25,
    });
    assert.equal(list.connectLinks.length, 1);

    const completed = await client.waitForConnectLink("cl-1", { intervalMs: 5, timeoutMs: 2000 });
    assert.equal(completed.connectLink.status, "completed");
    assert.equal(pollStep, 3);

    const oauthStart = await client.startServerOAuth("srv-1", { scopes: ["repo"] });
    assert.equal(oauthStart.authMethod, "cimd");
    const oauthStatus = await client.getServerOAuthStatus("srv-1");
    assert.equal(oauthStatus.hasUserGrant, true);
    const oauthDisconnect = await client.disconnectServerOAuth("srv-1", { reason: "user_revoked" });
    assert.equal(oauthDisconnect.revokedCount, 1);
    assert.ok(calls.some((c) => c.url.includes("reason=user_revoked")));
  });
});

describe("@smartmcp/sdk OAuth 2.1 + PKCE & Webhook Verification", () => {
  it("discovers RFC 9728/8414 metadata, computes PKCE S256, exchanges & refreshes tokens", async () => {
    const { fetch, calls } = createMockFetch((req) => {
      if (req.url.endsWith("/.well-known/oauth-protected-resource/mcp/eng")) {
        return jsonResponse({
          resource: "https://smartmcp.app/mcp/eng",
          authorization_servers: ["https://smartmcp.app"],
          scopes_supported: ["mcp:tools:read", "mcp:tools:call"],
        });
      }
      if (req.url.endsWith("/.well-known/oauth-authorization-server")) {
        return jsonResponse({
          issuer: "https://smartmcp.app",
          authorization_endpoint: "https://smartmcp.app/api/auth/oauth2/authorize",
          token_endpoint: "https://smartmcp.app/api/auth/oauth2/token",
          code_challenge_methods_supported: ["S256"],
          scopes_supported: ["openid", "offline_access", "mcp:tools:read", "mcp:tools:call"],
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/auth/oauth2/token")) {
        const form = String(req.body ?? "");
        if (form.includes("grant_type=authorization_code")) {
          return jsonResponse({
            access_token: "at_1",
            refresh_token: "rt_1",
            token_type: "DPoP",
            expires_in: 3600,
            scope: "mcp:tools:read mcp:tools:call",
          });
        }
        return jsonResponse({
          access_token: "at_2",
          refresh_token: "rt_2",
          token_type: "DPoP",
          expires_in: 3600,
          scope: "mcp:tools:read",
        });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const meta = await SmartMcpOAuth.discoverAuthMetadata("https://smartmcp.app", "eng", { fetch });
    assert.equal(meta.resource, "https://smartmcp.app/mcp/eng");
    assert.equal(meta.tokenEndpoint, "https://smartmcp.app/api/auth/oauth2/token");

    const pkce = await SmartMcpOAuth.generatePkcePair();
    assert.equal(pkce.codeChallengeMethod, "S256");
    const expectedChallenge = createHash("sha256")
      .update(pkce.codeVerifier, "utf8")
      .digest("base64url");
    assert.equal(pkce.codeChallenge, expectedChallenge);

    const authReq = await SmartMcpOAuth.createAuthorizationRequest({
      authorizationEndpoint: meta.authorizationEndpoint,
      clientId: "client-1",
      redirectUri: "http://127.0.0.1:43123/callback",
      scopes: ["mcp:tools:read", "mcp:tools:call"],
      resource: meta.resource,
      codeChallenge: pkce.codeChallenge,
    });
    const authUrl = new URL(authReq.url);
    assert.equal(authUrl.searchParams.get("code_challenge_method"), "S256");
    assert.equal(authUrl.searchParams.get("resource"), "https://smartmcp.app/mcp/eng");

    const exchanged = await SmartMcpOAuth.exchangeAuthorizationCode({
      tokenEndpoint: meta.tokenEndpoint,
      code: "code-123",
      redirectUri: "http://127.0.0.1:43123/callback",
      codeVerifier: pkce.codeVerifier,
      clientId: "client-1",
      resource: meta.resource,
      dpopProof: "dpop-proof-1",
      fetch,
    });
    assert.equal(exchanged.accessToken, "at_1");
    assert.equal(exchanged.refreshToken, "rt_1");

    const refreshed = await SmartMcpOAuth.refreshAccessToken({
      tokenEndpoint: meta.tokenEndpoint,
      refreshToken: "rt_1",
      clientId: "client-1",
      scope: "mcp:tools:read",
      fetch,
    });
    assert.equal(refreshed.accessToken, "at_2");

    // Default (no profileSlug) targets path-scoped /.well-known/oauth-protected-resource/mcp first
    const { fetch: defaultFetch, calls: defaultCalls } = createMockFetch((req) => {
      if (req.url.endsWith("/.well-known/oauth-protected-resource/mcp")) {
        return jsonResponse({
          resource: "https://smartmcp.app/mcp",
          authorization_servers: ["https://smartmcp.app"],
          scopes_supported: ["mcp:tools:read"],
        });
      }
      if (req.url.endsWith("/.well-known/oauth-authorization-server")) {
        return jsonResponse({ error: "not_found" }, 404);
      }
      if (req.url.endsWith("/.well-known/openid-configuration")) {
        return jsonResponse({
          issuer: "https://smartmcp.app",
          authorization_endpoint: "https://smartmcp.app/api/auth/oauth2/authorize",
          token_endpoint: "https://smartmcp.app/api/auth/oauth2/token",
        });
      }
      return jsonResponse({ error: "unexpected" }, 404);
    });
    const defaultMeta = await SmartMcpOAuth.discoverAuthMetadata(
      "https://smartmcp.app",
      undefined,
      {
        fetch: defaultFetch,
      },
    );
    assert.equal(defaultMeta.resource, "https://smartmcp.app/mcp");
    assert.equal(
      defaultCalls[0]?.url,
      "https://smartmcp.app/.well-known/oauth-protected-resource/mcp",
    );
    assert.equal(defaultCalls[2]?.url, "https://smartmcp.app/.well-known/openid-configuration");
    assert.equal(refreshed.scope, "mcp:tools:read");
    assert.ok(String(calls[3]?.body).includes("scope=mcp%3Atools%3Aread"));
  });

  it("verifies HMAC-SHA256 v1= webhook signatures, replay timestamps, and seenNonces", async () => {
    const signingSecret = "whsec_test_signing_secret_1234";
    const rawBody = JSON.stringify({ id: "evt-1", event: "mrtr.approved" });
    const nowMs = Date.parse("2026-12-17T05:00:00.000Z");
    const timestamp = "2026-12-17T05:00:00.000Z";
    const nonce = "nonce-abc-1";
    const signature = await computeSmartMcpWebhookSignature({
      rawBody,
      timestamp,
      nonce,
      signingSecret,
    });
    assert.ok(signature.startsWith("v1="));

    const seenNonces = new Set<string>();
    const valid = await verifySmartMcpWebhook({
      rawBody,
      timestamp,
      nonce,
      signature,
      signingSecret,
      seenNonces,
      nowMs,
    });
    assert.equal(valid, true);
    assert.equal(seenNonces.has(nonce), true);

    // Replay nonce rejected
    assert.equal(
      await verifySmartMcpWebhook({
        rawBody,
        timestamp,
        nonce,
        signature,
        signingSecret,
        seenNonces,
        nowMs,
      }),
      false,
    );

    // Tampered body rejected
    assert.equal(
      await verifySmartMcpWebhook({
        rawBody: '{"id":"evt-1","event":"mrtr.denied"}',
        timestamp,
        nonce: "nonce-2",
        signature,
        signingSecret,
        nowMs,
      }),
      false,
    );

    // Expired timestamp rejected (> 300s)
    assert.equal(
      await verifySmartMcpWebhook({
        rawBody,
        timestamp,
        nonce: "nonce-3",
        signature,
        signingSecret,
        toleranceSec: 300,
        nowMs: nowMs + 301_000,
      }),
      false,
    );

    // Header helper extracts X-SmartMCP-* headers
    const headers = new Headers({
      "X-SmartMCP-Timestamp": timestamp,
      "X-SmartMCP-Nonce": "nonce-4",
      "X-SmartMCP-Signature-256": await computeSmartMcpWebhookSignature({
        rawBody,
        timestamp,
        nonce: "nonce-4",
        signingSecret,
      }),
    });
    assert.equal(
      await verifySmartMcpWebhookHeaders({
        headers,
        rawBody,
        signingSecret,
        nowMs,
      }),
      true,
    );
  });
});

describe("@smartmcp/sdk Framework Adapters (Vercel, OpenAI, Anthropic, Gemini, LangChain)", () => {
  it("supports Vercel AI SDK adapter via ?format=mcp (never ?format=vercel) with MRTR/auth hooks", async () => {
    let callIdx = 0;
    const { fetch, calls } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.includes("/tools?")) {
        return jsonResponse({
          format: "mcp",
          tools: [
            {
              name: "linear__list_issues",
              description: "List Linear issues",
              inputSchema: { type: "object", properties: { team: { type: "string" } } },
            },
          ],
        });
      }
      callIdx += 1;
      if (callIdx === 1) {
        return jsonResponse({
          ok: true,
          tool: "linear__list_issues",
          result: { content: [{ type: "text", text: "ENG-1" }], isError: false },
        });
      }
      return jsonResponse({
        ok: true,
        tool: "linear__list_issues",
        result: {
          approvalRequired: true,
          mrtrStatus: "input_required",
          approvalId: "apr-v1",
          approvalUrl: "https://smartmcp.app/approvals?id=apr-v1",
          content: [{ type: "text", text: "Approve at https://smartmcp.app/approvals?id=apr-v1" }],
        },
      });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_ops",
      profileSlug: "ops",
      fetch,
    });

    const wrappedSchemas: unknown[] = [];
    const tools = await toVercelAiTools(client, {
      jsonSchema: (s) => {
        const w = { wrapped: s };
        wrappedSchemas.push(w);
        return w;
      },
      onApprovalRequired: (challenge) => ({
        paused: true,
        approvalId: challenge.approvalId,
      }),
    });

    assert.equal(calls[0]?.url, "https://smartmcp.app/mcp/ops/tools?format=mcp");
    assert.equal(wrappedSchemas.length, 1);
    assert.ok(tools.linear__list_issues);

    const firstExec = await tools.linear__list_issues.execute({ team: "ENG" });
    assert.equal((firstExec as { ok: boolean }).ok, true);

    const secondExec = await tools.linear__list_issues.execute({ team: "SEC" });
    assert.deepEqual(secondExec, { paused: true, approvalId: "apr-v1" });

    // Backwards-compatible method on SmartMcpClient wraps raw JSON schema with Vercel AI SDK's
    // cross-realm Symbol.for("vercel.ai.schema") + validate() contract automatically
    const compatTools = await client.toVercelAiTools();
    assert.ok(compatTools.linear__list_issues);
    const defaultSchema = compatTools.linear__list_issues.inputSchema;
    assert.equal(defaultSchema[Symbol.for("vercel.ai.schema")], true);
    assert.deepEqual(defaultSchema.jsonSchema, {
      type: "object",
      properties: { team: { type: "string" } },
    });
    assert.deepEqual(defaultSchema.validate({ team: "ENG" }), {
      success: true,
      value: { team: "ENG" },
    });
    assert.equal(defaultSchema.validate("not-an-object").success, false);
  });

  it("supports OpenAI Chat, Responses, and @openai/agents Streamable HTTP config", async () => {
    const { fetch, calls } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.includes("format=openai")) {
        return jsonResponse({
          format: "openai",
          tools: [
            {
              type: "function",
              function: {
                name: "github__get_issue",
                description: "Get issue",
                parameters: { type: "object", properties: { id: { type: "number" } } },
                strict: false,
              },
              defer_loading: true,
            },
          ],
        });
      }
      return jsonResponse({
        ok: true,
        tool: "github__get_issue",
        result: { content: [{ type: "text", text: '{"id":42,"title":"Fix"}' }] },
      });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_oa",
      profileSlug: "eng",
      fetch,
    });

    const oaTools = await toOpenAiTools(client, { deferTools: true });
    assert.equal(oaTools[0]?.function.name, "github__get_issue");
    assert.equal(
      calls[0]?.url,
      "https://smartmcp.app/mcp/eng/tools?format=openai&defer_tools=true",
    );

    const oaResponsesTools = await toOpenAiResponsesTools(client);
    assert.deepEqual(oaResponsesTools[0], {
      type: "function",
      name: "github__get_issue",
      description: "Get issue",
      parameters: { type: "object", properties: { id: { type: "number" } } },
      strict: false,
    });

    const chatMsg = await handleOpenAiToolCall(client, {
      id: "call_1",
      type: "function",
      function: { name: "github__get_issue", arguments: '{"id":42}' },
    });
    assert.deepEqual(chatMsg, {
      role: "tool",
      tool_call_id: "call_1",
      content: '{"id":42,"title":"Fix"}',
    });

    const respOutput = await handleOpenAiResponseToolCall(client, {
      call_id: "fc_9",
      name: "github__get_issue",
      arguments: { id: 42 },
    });
    assert.deepEqual(respOutput, {
      type: "function_call_output",
      call_id: "fc_9",
      output: '{"id":42,"title":"Fix"}',
    });

    const mcpConfig = await toOpenAiAgentsMcpConfig(client, { servers: ["github"] });
    assert.equal(mcpConfig.url, "https://smartmcp.app/mcp/eng?servers=github");
    assert.equal(mcpConfig.requestInit.headers.Authorization, "Bearer smcp_oa");
  });

  it("supports Anthropic Claude Messages API tool adapter", async () => {
    const { fetch } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.includes("format=anthropic")) {
        return jsonResponse({
          format: "anthropic",
          tools: [
            {
              name: "notion__search",
              description: "Search Notion",
              input_schema: { type: "object", properties: { query: { type: "string" } } },
            },
          ],
        });
      }
      if (req.url.includes("notion__fail")) {
        return jsonResponse({
          ok: false,
          tool: "notion__fail",
          result: { isError: true, content: [{ type: "text", text: "Page not found" }] },
        });
      }
      return jsonResponse({
        ok: true,
        tool: "notion__search",
        result: { isError: false, content: [{ type: "text", text: "Found 2 docs" }] },
      });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_ant",
      profileSlug: "docs",
      fetch,
    });

    const tools = await toAnthropicTools(client);
    assert.equal(tools[0]?.name, "notion__search");

    const single = await handleAnthropicToolUse(client, {
      type: "tool_use",
      id: "toolu_1",
      name: "notion__search",
      input: { query: "runbook" },
    });
    assert.deepEqual(single, {
      type: "tool_result",
      tool_use_id: "toolu_1",
      content: "Found 2 docs",
    });

    const multi = await handleAnthropicMessage(client, {
      content: [
        { type: "text" },
        { type: "tool_use", id: "toolu_2", name: "notion__search", input: { query: "q" } },
        { type: "tool_use", id: "toolu_3", name: "notion__fail", input: {} },
      ],
    });
    assert.deepEqual(multi, [
      { type: "tool_result", tool_use_id: "toolu_2", content: "Found 2 docs" },
      { type: "tool_result", tool_use_id: "toolu_3", content: "Page not found", is_error: true },
    ]);
  });

  it("supports Google Gemini FunctionDeclarations ($schema-stripped) and functionResponse", async () => {
    const { fetch } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.includes("format=gemini")) {
        return jsonResponse({
          format: "gemini",
          tools: [
            {
              name: "slack__list_channels",
              description: "List channels",
              parameters: {
                $schema: "https://json-schema.org/draft/2020-12/schema",
                type: "object",
                properties: { limit: { type: "integer" } },
              },
            },
          ],
        });
      }
      return jsonResponse({
        ok: true,
        tool: "slack__list_channels",
        result: {
          structuredContent: { channels: ["#general", "#eng"] },
          content: [{ type: "text", text: "2 channels" }],
        },
      });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_gem",
      profileSlug: "comms",
      fetch,
    });

    const decls = await toGeminiFunctionDeclarations(client);
    assert.equal(decls[0]?.name, "slack__list_channels");
    assert.equal("$schema" in (decls[0]?.parameters ?? {}), false);

    const wrapped = await toGeminiTools(client);
    assert.equal(wrapped[0]?.functionDeclarations.length, 1);

    const part = await handleGeminiFunctionCall(client, {
      name: "slack__list_channels",
      args: { limit: 10 },
      id: "call_g1",
    });
    assert.deepEqual(part, {
      functionResponse: {
        name: "slack__list_channels",
        id: "call_g1",
        response: {
          ok: true,
          channels: ["#general", "#eng"],
          output: "2 channels",
        },
      },
    });
  });

  it("supports LangChain tool descriptors and 1-line wrapLangChainTools factory", async () => {
    const { fetch } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.includes("format=mcp")) {
        return jsonResponse({
          format: "mcp",
          tools: [
            {
              name: "jira__create_ticket",
              description: "Create Jira issue",
              inputSchema: { type: "object", properties: { summary: { type: "string" } } },
            },
          ],
        });
      }
      return jsonResponse({
        ok: true,
        tool: "jira__create_ticket",
        result: { content: [{ type: "text", text: "ENG-404" }] },
      });
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_lc",
      profileSlug: "pm",
      fetch,
    });

    const descriptors = await toLangChainTools(client);
    assert.equal(descriptors[0]?.name, "jira__create_ticket");
    assert.equal(await descriptors[0]?.func({ summary: "Fix bug" }), "ENG-404");

    const wrapped = await wrapLangChainTools(client, (fn, meta) => ({
      ...meta,
      invoke: fn,
    }));
    assert.equal(wrapped.length, 1);
    assert.equal(await wrapped[0]?.invoke({ summary: "Ship SDK" }), "ENG-404");
  });

  it("handles edge cases: explicit profile requirement for REST tools, MRTR resume, SARIF scan, adapter error hooks, and abort/timeout", async () => {
    const { fetch, calls } = createMockFetch((req) => {
      if (req.method === "GET" && req.url.endsWith("/mcp/billing/tools?format=mcp")) {
        return jsonResponse({
          format: "mcp",
          tools: [
            { name: "stripe__refund", description: "Refund", inputSchema: { type: "object" } },
          ],
        });
      }
      if (req.method === "POST" && req.url.endsWith("/mcp/billing/tools/stripe__refund/call")) {
        return jsonResponse(
          {
            error: "auth_required",
            message: "Connect Stripe first",
            data: { connectUrl: "https://smartmcp.app/catalog?connectServer=srv-s" },
          },
          401,
        );
      }
      if (req.method === "POST" && req.url.endsWith("/mcp")) {
        const rpc = req.body as { id: number; params?: Record<string, unknown> };
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            isError: false,
            content: [{ type: "text", text: "resumed" }],
            echoed: rpc.params,
          },
        });
      }
      if (req.method === "POST" && req.url.endsWith("/api/v1/skills/scan")) {
        return jsonResponse({
          $schema: "https://json.schemastore.org/sarif-2.1.0.json",
          version: "2.1.0",
          runs: [],
        });
      }
      if (req.method === "GET" && req.url.endsWith("/api/v1/connect-links/cl-pend")) {
        return jsonResponse({
          connectLink: {
            id: "cl-pend",
            profileId: "p",
            serverId: "s",
            url: "u",
            status: "pending",
          },
        });
      }
      if (req.method === "GET" && req.url.endsWith("/api/v1/connect-links/cl-exp")) {
        return jsonResponse({
          connectLink: { id: "cl-exp", profileId: "p", serverId: "s", url: "u", status: "expired" },
        });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const defaultClient = new SmartMcpClient({ apiKey: "smcp_def", fetch });
    assert.equal(defaultClient.getMcpUrl(), "https://smartmcp.app/mcp");

    const resumed = await defaultClient.callTool(
      "stripe__refund",
      { id: "ch_1" },
      {
        requestState: "trace/apr/sig",
        inputResponses: { approval: { action: "accept", content: { approved: true } } },
        clientCapabilities: { elicitation: { url: {} } },
      },
    );
    assert.equal(resumed.isError, false);
    const rpcParams = (calls[0]?.body as { params?: Record<string, unknown> })?.params;
    assert.equal(rpcParams?.requestState, "trace/apr/sig");
    assert.deepEqual(rpcParams?.inputResponses, {
      approval: { action: "accept", content: { approved: true } },
    });

    const sarif = await defaultClient.scanSkill({ target: "s", content: "# ok", format: "sarif" });
    assert.equal(sarif.version, "2.1.0");

    // REST tools endpoints require an explicit profileSlug or profileId (never silently guess "default")
    await assert.rejects(
      () => defaultClient.getTools("mcp"),
      (err: unknown) =>
        err instanceof SmartMcpError && err.status === 400 && err.code === "profile_required",
    );
    await assert.rejects(
      () => defaultClient.executeTool("stripe__refund", {}),
      (err: unknown) =>
        err instanceof SmartMcpError && err.status === 400 && err.code === "profile_required",
    );

    const vercelTools = await toVercelAiTools(defaultClient, {
      profileSlug: "billing",
      onAuthRequired: (err) => ({ needsAuth: true, connectUrl: err.connectUrl }),
    });
    const authRes = await vercelTools.stripe__refund?.execute({});
    assert.deepEqual(authRes, {
      needsAuth: true,
      connectUrl: "https://smartmcp.app/catalog?connectServer=srv-s",
    });

    const caughtAnthropic = await handleAnthropicToolUse(
      defaultClient,
      { type: "tool_use", id: "t1", name: "stripe__refund", input: {} },
      { profileSlug: "billing", catchErrors: true },
    );
    assert.equal(caughtAnthropic.is_error, true);

    await assert.rejects(
      () =>
        handleOpenAiToolCall(defaultClient, {
          id: "c1",
          function: { name: "stripe__refund", arguments: "{not-json" },
        }),
      (err: unknown) => err instanceof SmartMcpError && err.status === 400,
    );

    const exp = await defaultClient.waitForConnectLink("cl-exp", { intervalMs: 1, timeoutMs: 200 });
    assert.equal(exp.connectLink.status, "expired");

    await assert.rejects(
      () => defaultClient.waitForConnectLink("cl-pend", { intervalMs: 10, timeoutMs: 20 }),
      (err: unknown) => err instanceof SmartMcpError && err.code === "connect_link_timeout",
    );

    const ac = new AbortController();
    ac.abort(new Error("user_cancelled"));
    await assert.rejects(
      () => defaultClient.waitForConnectLink("cl-pend", { signal: ac.signal }),
      /user_cancelled/,
    );
  });

  it("enforces redirect:'error', RFC 9207 validateAuthorizationCallback, and MCP 2026-07-28 RPC wrappers", async () => {
    const { fetch, calls } = createMockFetch((req) => {
      const rpc = req.body as { method?: string; id?: number; params?: Record<string, unknown> };
      if (rpc?.method === "server/discover") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            protocolVersion: SMARTMCP_PROTOCOL_VERSION,
            supportedVersions: [SMARTMCP_PROTOCOL_VERSION],
            capabilities: {
              tools: {},
              extensions: { "io.modelcontextprotocol/tasks": {} },
            },
          },
        });
      }
      if (rpc?.method === "tasks/get") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            resultType: "complete",
            taskId: rpc.params?.taskId,
            status: "input_required",
            cancelRequested: false,
            taskKind: "mrtr_approval",
            toolName: "stripe__refund",
            tier: "tier_3_critical",
            sideEffectClass: "financial",
            delegationRunId: "run-99",
            tainted: true,
            taintSourceTool: "web__fetch",
            responsibleSub: "usr_alice",
            inputRequests: {
              approval: { mode: "url", url: "https://smartmcp.app/approvals?id=apr-1" },
            },
            errorCode: -32042,
            protocolVersion: SMARTMCP_PROTOCOL_VERSION,
          },
        });
      }
      if (rpc?.method === "tasks/update") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            taskId: rpc.params?.taskId,
            status: "completed",
            approvalStatus: "approved",
          },
        });
      }
      if (rpc?.method === "tasks/cancel") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: { taskId: rpc.params?.taskId, status: "cancelled" },
        });
      }
      if (rpc?.method === "resources/list") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            resources: [{ uri: "smartmcp://catalog/map", name: "connected-catalog-map" }],
          },
        });
      }
      if (rpc?.method === "resources/read") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            contents: [{ uri: rpc.params?.uri, mimeType: "text/plain", text: "map-body" }],
          },
        });
      }
      if (rpc?.method === "skills/list") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            skills: [
              {
                uri: "skill://smartmcp-quickstart/SKILL.md",
                slug: "smartmcp-quickstart",
                name: "SmartMCP Cloud Quickstart",
                description: "Quickstart",
              },
            ],
            ttlMs: 300000,
            cacheScope: "public",
          },
        });
      }
      if (rpc?.method === "skills/get") {
        return jsonResponse({
          jsonrpc: "2.0",
          id: rpc.id,
          result: {
            skill: { slug: rpc.params?.slug ?? "smartmcp-quickstart" },
            content: "# Quickstart\n",
            ttlMs: 300000,
            cacheScope: "public",
          },
        });
      }
      return jsonResponse({ error: "unexpected" }, 500);
    });

    const client = new SmartMcpClient({
      baseUrl: "https://smartmcp.app",
      apiKey: "smcp_v2026_test",
      profileSlug: "eng",
      fetch,
    });

    const discovered = await client.discoverServer();
    assert.equal(discovered.protocolVersion, SMARTMCP_PROTOCOL_VERSION);

    const task = await client.getTask("task-ts-1");
    const taskResultType: string | undefined = task.resultType;
    const taskTier: string | undefined = task.tier;
    const taskCancelRequested: boolean | undefined = task.cancelRequested;
    const taskDelegationRunId: string | undefined = task.delegationRunId;
    const taskTainted: boolean | undefined = task.tainted;
    const taskTaintSourceTool: string | undefined = task.taintSourceTool;
    const taskResponsibleSub: string | undefined = task.responsibleSub;
    const taskInputRequests: Record<string, unknown> | undefined = task.inputRequests;
    const taskErrorCode: number | undefined = task.errorCode;
    assert.equal(task.status, "input_required");
    assert.equal(taskResultType, "complete");
    assert.equal(taskTier, "tier_3_critical");
    assert.equal(taskCancelRequested, false);
    assert.equal(taskDelegationRunId, "run-99");
    assert.equal(taskTainted, true);
    assert.equal(taskTaintSourceTool, "web__fetch");
    assert.equal(taskResponsibleSub, "usr_alice");
    assert.ok(taskInputRequests && "approval" in taskInputRequests);
    assert.equal(taskErrorCode, -32042);

    const updated = await client.updateTask("task-ts-1", {
      action: "approve",
      inputResponses: { decision: "approved" },
      reason: "Approved in ticket",
    });
    assert.equal(updated.approvalStatus, "approved");

    const cancelled = await client.cancelTask("task-ts-1");
    assert.equal(cancelled.status, "cancelled");

    const resources = await client.listResources();
    assert.equal(resources.resources[0]?.uri, "smartmcp://catalog/map");

    const readRes = await client.readResource("smartmcp://catalog/map");
    assert.equal(readRes.contents[0]?.text, "map-body");

    const skills = await client.listSkills({ category: "Onboarding", limit: 5 });
    assert.equal(skills.skills[0]?.slug, "smartmcp-quickstart");

    const skill = await client.getSkill({ slug: "smartmcp-quickstart" });
    assert.equal(skill.content, "# Quickstart\n");

    assert.equal(calls.length, 8);
    for (const c of calls) {
      assert.equal(c.redirect, "error", `Expected redirect:'error' on ${c.method} ${c.url}`);
    }

    // RFC 9207 §2.4 exact string comparison in validateAuthorizationCallback
    const authReq = await SmartMcpOAuth.createAuthorizationRequest({
      authorizationEndpoint: "https://smartmcp.app/api/auth/oauth2/authorize",
      clientId: "cli-1",
      redirectUri: "http://127.0.0.1:8765/callback",
      expectedIssuer: "https://smartmcp.app/TenantA",
    });
    assert.equal(authReq.expectedIssuer, "https://smartmcp.app/TenantA");
    validateAuthorizationCallback({
      expectedState: authReq.state,
      returnedState: authReq.state,
      expectedIssuer: authReq.expectedIssuer,
      returnedIss: "https://smartmcp.app/TenantA",
      requireIss: true,
    });
    for (const mismatchedIss of [
      "https://smartmcp.app/tenanta/",
      "https://smartmcp.app/tenanta",
      "https://smartmcp.app/TenantA/",
      "https://SMARTMCP.APP/TenantA",
      "https://evil.example",
    ]) {
      assert.throws(
        () =>
          validateAuthorizationCallback({
            expectedState: authReq.state,
            returnedState: authReq.state,
            expectedIssuer: "https://smartmcp.app/TenantA",
            returnedIss: mismatchedIss,
            requireIss: true,
          }),
        /iss parameter/i,
        `Expected strict RFC 9207 §2.4 rejection for iss=${mismatchedIss}`,
      );
    }
    assert.throws(
      () =>
        validateAuthorizationCallback({
          expectedState: authReq.state,
          returnedState: "tampered",
        }),
      /state mismatch/i,
    );
    assert.throws(
      () =>
        SmartMcpOAuth.validateAuthorizationCallback({
          expectedState: authReq.state,
          returnedState: authReq.state,
          expectedIssuer: "https://smartmcp.app/TenantA",
          returnedIss: null,
          requireIss: true,
        }),
      /missing required RFC 9207 iss/i,
    );
  });
});
