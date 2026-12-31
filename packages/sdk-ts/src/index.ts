import { toVercelAiTools, type VercelAiToolsOptions } from "./adapters/vercel.js";
import { SmartMcpError, SmartMcpRateLimitError, throwSmartMcpResponseError } from "./errors.js";
import {
  createAuthorizationRequest,
  discoverAuthMetadata,
  exchangeAuthorizationCode,
  generatePkcePair,
  refreshAccessToken,
  SmartMcpOAuth,
  validateAuthorizationCallback,
} from "./oauth.js";
import {
  type AccessRequestRecord,
  type CallToolOptions,
  type ConnectLinkRecord,
  type CreateAccessRequestInput,
  type CreateConnectLinkInput,
  type CreateConnectLinkResponse,
  type CreateProfileInput,
  type CreateTriggerInput,
  type CreateTriggerResponse,
  DEFAULT_SMARTMCP_BASE_URL,
  type DecideAccessRequestInput,
  type DecideApprovalInput,
  type DecideApprovalResponse,
  type DelegationRunRecord,
  type DeleteTriggerResponse,
  type DisconnectServerOAuthOptions,
  type DisconnectServerOAuthResponse,
  type ExecuteToolOptions,
  type ExecuteToolResponse,
  type GetConnectLinkResponse,
  type GetNetRoiOptions,
  type GetToolsOptions,
  type GetTopologyOptions,
  type ListAccessRequestsOptions,
  type ListConnectLinksOptions,
  type ListConnectLinksResponse,
  type ListDelegationRunsOptions,
  type ListTriggersOptions,
  type ListTriggersResponse,
  type McpGetSkillInput,
  type McpGetSkillResult,
  type McpInitializeResult,
  type McpListResourcesResult,
  type McpListSkillsResult,
  type McpListToolsResult,
  type McpReadResourceResult,
  type McpServerDiscoverResult,
  type McpTaskResult,
  type McpToolCallResult,
  type McpUpdateTaskInput,
  type MrtrApprovalRecord,
  type NarrowingOptions,
  type NetRoiReport,
  type ProfileRecord,
  type RequestControlOptions,
  type RestToolsFormat,
  type RestToolsResponse,
  type ScanSkillInput,
  type ServerOAuthStatus,
  type SkillSecurityReport,
  SMARTMCP_PROTOCOL_VERSION,
  type SmartMcpClientInfo,
  type SmartMcpClientOptions,
  type SmartMcpSurface,
  type SmartMcpValidationMode,
  type StartServerOAuthInput,
  type StartServerOAuthResponse,
  type TopologyConfiguration,
  type VercelAiJsonSchema,
  type VercelAiTool,
  type WaitForApprovalOptions,
  type WaitForConnectLinkOptions,
} from "./types.js";
import {
  computeSmartMcpWebhookSignature,
  verifySmartMcpWebhook,
  verifySmartMcpWebhookHeaders,
} from "./webhook.js";

export * from "./errors.js";
export * from "./oauth.js";
export * from "./types.js";
export * from "./webhook.js";
export {
  computeSmartMcpWebhookSignature,
  createAuthorizationRequest,
  discoverAuthMetadata,
  exchangeAuthorizationCode,
  generatePkcePair,
  refreshAccessToken,
  SmartMcpOAuth,
  toVercelAiTools,
  type VercelAiToolsOptions,
  validateAuthorizationCallback,
  verifySmartMcpWebhook,
  verifySmartMcpWebhookHeaders,
};

const DEFAULT_TIMEOUT_MS = 60_000;
const TERMINAL_CONNECT_LINK_STATUSES = new Set(["completed", "failed", "expired"]);
const SAFE_503_RETRY_RPC_METHODS = new Set([
  "initialize",
  "ping",
  "server/discover",
  "tools/list",
  "resources/list",
  "resources/read",
  "resources/templates/list",
  "prompts/list",
  "prompts/get",
  "skills/list",
  "skills/get",
  "tasks/list",
  "tasks/get",
]);

function hasHeaderValue(headers: Record<string, string>, name: string): string | null {
  const lower = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === lower && v.trim().length > 0) {
      return v.trim();
    }
  }
  return null;
}

function encodeSep2243McpName(value: string): string {
  // SEP-2243 + RFC 9110 §5.5: encode values with leading/trailing whitespace, control/non-ASCII
  // characters, or collisions with the `=?base64?` sentinel.
  let needsEncoding = value.startsWith("=?base64?") || value !== value.trim();
  if (!needsEncoding) {
    for (let i = 0; i < value.length; i += 1) {
      const code = value.charCodeAt(i);
      if (code < 0x20 || code > 0x7e) {
        needsEncoding = true;
        break;
      }
    }
  }
  if (!needsEncoding) {
    return value;
  }
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return `=?base64?${btoa(binary)}?=`;
}

function canRetry503(init: {
  method: string;
  headers: Record<string, string>;
  allow503Retry?: boolean;
}): boolean {
  if (init.allow503Retry) return true;
  const upperMethod = init.method.toUpperCase();
  if (upperMethod === "GET" || upperMethod === "HEAD") {
    return true;
  }
  if (hasHeaderValue(init.headers, "idempotency-key")) {
    return true;
  }
  const rpcMethod = hasHeaderValue(init.headers, "mcp-method");
  if (rpcMethod && SAFE_503_RETRY_RPC_METHODS.has(rpcMethod)) {
    return true;
  }
  return false;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

/**
 * Extracts readable text from a SmartMCP REST `ExecuteToolResponse` or MCP `CallToolResult`,
 * preserving TOON-pruned text blocks when present and falling back to JSON serialization.
 */
export function extractToolResultText(
  responseOrResult: ExecuteToolResponse | McpToolCallResult,
): string {
  const result =
    "result" in responseOrResult && isRecord(responseOrResult.result)
      ? (responseOrResult.result as McpToolCallResult)
      : (responseOrResult as McpToolCallResult);
  const items = result?.content;
  if (Array.isArray(items)) {
    const texts = items
      .filter((item) => item.type === "text" && typeof item.text === "string")
      .map((item) => item.text as string);
    if (texts.length > 0) {
      return texts.join("\n");
    }
  }
  if (result?.structuredContent !== undefined) {
    return JSON.stringify(result.structuredContent);
  }
  if ("message" in responseOrResult && typeof responseOrResult.message === "string") {
    return responseOrResult.message;
  }
  return JSON.stringify(result ?? responseOrResult);
}

function normalizeBaseUrl(raw?: string): string {
  const candidate = (raw ?? DEFAULT_SMARTMCP_BASE_URL).trim();
  const parsed = new URL(candidate);
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("SmartMCP baseUrl must use https:// (or http:// for local development).");
  }
  if (parsed.username || parsed.password) {
    throw new Error("SmartMCP baseUrl must not contain embedded credentials.");
  }
  return parsed.origin + parsed.pathname.replace(/\/+$/, "");
}

function parseRetryAfterHeaderMs(raw: string | null): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const secs = Number.parseInt(trimmed, 10);
    return Number.isFinite(secs) && secs >= 0 ? secs * 1000 : null;
  }
  const ts = Date.parse(trimmed);
  if (Number.isFinite(ts)) {
    return Math.max(0, ts - Date.now());
  }
  return null;
}

function appendNarrowingParams(search: URLSearchParams, opts?: NarrowingOptions): void {
  if (!opts) return;
  if (opts.servers && opts.servers.length > 0) {
    search.set("servers", opts.servers.join(","));
  }
  if (opts.tools && opts.tools.length > 0) {
    search.set("tools", opts.tools.join(","));
  }
  if (opts.hideSensitive) {
    search.set("hide_sensitive", "true");
  }
}

async function parseJsonOrSsePayload(response: Response): Promise<unknown> {
  const contentType = (response.headers.get("content-type") ?? "").toLowerCase();
  const text = await response.text();
  if (!text.trim()) return null;

  if (contentType.includes("text/event-stream")) {
    const frames = text.split(/\r?\n\r?\n/);
    const jsonCandidates: string[] = [];
    for (const frame of frames) {
      const dataLines: string[] = [];
      for (const line of frame.split(/\r?\n/)) {
        if (line.startsWith("data:")) {
          dataLines.push(line.slice(5).trimStart());
        }
      }
      const joined = dataLines.join("\n").trim();
      if (joined && joined !== "[DONE]") {
        jsonCandidates.push(joined);
      }
    }
    let fallbackParsed: unknown = null;
    for (let i = jsonCandidates.length - 1; i >= 0; i -= 1) {
      const candidate = jsonCandidates[i];
      if (!candidate) continue;
      try {
        const parsed = JSON.parse(candidate) as unknown;
        if (isRecord(parsed) && ("result" in parsed || "error" in parsed)) {
          return parsed;
        }
        if (fallbackParsed === null) {
          fallbackParsed = parsed;
        }
      } catch {
        // Ignore non-JSON SSE frames.
      }
    }
    return fallbackParsed;
  }

  try {
    return JSON.parse(text) as unknown;
  } catch {
    return { message: text };
  }
}

function abortError(signal?: AbortSignal): Error {
  const reason = signal?.reason;
  if (reason instanceof Error) return reason;
  return new SmartMcpError(typeof reason === "string" ? reason : "Request aborted", {
    status: 499,
    code: "aborted",
    retryable: false,
  });
}

async function sleepWithSignal(ms: number, signal?: AbortSignal): Promise<void> {
  if (signal?.aborted) {
    throw abortError(signal);
  }
  if (ms <= 0) return;
  await new Promise<void>((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      resolve();
    }, ms);
    const onAbort = () => {
      cleanup();
      reject(abortError(signal));
    };
    const cleanup = () => {
      clearTimeout(timer);
      signal?.removeEventListener("abort", onAbort);
    };
    signal?.addEventListener("abort", onAbort, { once: true });
  });
}

/**
 * Official SmartMCP Managed Cloud TypeScript client (`MCP 2026-07-28`).
 *
 * Security guarantee: only sends your scoped SmartMCP API key or OAuth 2.1 access token
 * to the configured SmartMCP gateway. Upstream SaaS tokens never leave SmartMCP Vault KMS.
 */
export class SmartMcpClient {
  private readonly baseUrl: string;
  readonly #bearerToken: string | null;
  readonly #tokenProvider?: () => Promise<string> | string;
  readonly #dpopProofProvider?: (input: {
    method: string;
    url: string;
    accessToken?: string | null;
    nonce?: string | null;
  }) => Promise<string> | string;
  private readonly defaultProfileSlug?: string;
  private readonly defaultProfileId?: string;
  private readonly surface?: SmartMcpSurface;
  private readonly actingUser?: string;
  private readonly validationMode?: SmartMcpValidationMode;
  private readonly defaultServers?: string[];
  private readonly defaultTools?: string[];
  private readonly defaultHideSensitive: boolean;
  private readonly protocolVersion: string;
  private readonly timeoutMs: number;
  private readonly maxRetries: number;
  private readonly clientInfo: SmartMcpClientInfo;
  private readonly defaultHeaders: Record<string, string>;
  private readonly fetchImpl: typeof globalThis.fetch;
  private activeSessionId: string | null = null;
  private activeDpopNonce: string | null = null;
  private nextRpcId = 1;

  constructor(options: SmartMcpClientOptions = {}) {
    this.baseUrl = normalizeBaseUrl(options.baseUrl);
    const token = (options.apiKey ?? options.accessToken ?? "").trim();
    this.#bearerToken = token.length > 0 ? token : null;
    this.#tokenProvider = options.tokenProvider;
    this.#dpopProofProvider = options.dpopProofProvider;
    this.defaultProfileSlug = options.profileSlug?.trim() || undefined;
    this.defaultProfileId = options.profileId?.trim() || undefined;
    this.surface = options.surface;
    this.actingUser = options.actingUser?.trim() || undefined;
    this.validationMode = options.validationMode;
    this.defaultServers =
      options.defaultServers && options.defaultServers.length > 0
        ? [...options.defaultServers]
        : undefined;
    this.defaultTools =
      options.defaultTools && options.defaultTools.length > 0
        ? [...options.defaultTools]
        : undefined;
    this.defaultHideSensitive = Boolean(options.hideSensitive);
    this.protocolVersion = options.protocolVersion?.trim() || SMARTMCP_PROTOCOL_VERSION;
    this.timeoutMs =
      typeof options.timeoutMs === "number" &&
      Number.isFinite(options.timeoutMs) &&
      options.timeoutMs >= 0
        ? options.timeoutMs
        : DEFAULT_TIMEOUT_MS;
    this.maxRetries =
      typeof options.maxRetries === "number" &&
      Number.isFinite(options.maxRetries) &&
      options.maxRetries >= 0
        ? Math.floor(options.maxRetries)
        : 0;
    this.clientInfo = options.clientInfo ?? {
      name: options.clientName?.trim() || "@smartmcp/sdk",
      version: options.clientVersion?.trim() || "1.0.0",
    };
    this.defaultHeaders = { ...(options.defaultHeaders ?? {}) };
    const resolvedFetch = options.fetch ?? globalThis.fetch;
    if (typeof resolvedFetch !== "function") {
      throw new Error("A global or custom fetch implementation is required.");
    }
    this.fetchImpl = resolvedFetch;
  }

  /** Active `Mcp-Session-Id` negotiated during `initialize()`, if any. */
  get sessionId(): string | null {
    return this.activeSessionId;
  }

  /** Active `Mcp-Session-Id` negotiated during `initialize()`, if any. */
  getSessionId(): string | null {
    return this.activeSessionId;
  }

  /** Latest RFC 9449 `DPoP-Nonce` received from the gateway, if any. */
  get dpopNonce(): string | null {
    return this.activeDpopNonce;
  }

  /** Redacted serialization for safe logging (`apiKey`/tokens are never emitted). */
  toJSON(): Record<string, unknown> {
    return {
      baseUrl: this.baseUrl,
      profileSlug: this.defaultProfileSlug ?? null,
      profileId: this.defaultProfileId ?? null,
      protocolVersion: this.protocolVersion,
      hasAuthToken: Boolean(this.#bearerToken),
      hasTokenProvider: Boolean(this.#tokenProvider),
      hasDpopProvider: Boolean(this.#dpopProofProvider),
      sessionId: this.activeSessionId,
    };
  }

  [Symbol.for("nodejs.util.inspect.custom")](): Record<string, unknown> {
    return this.toJSON();
  }

  private resolveNarrowing(opts?: NarrowingOptions): NarrowingOptions {
    return {
      servers: opts?.servers !== undefined ? opts.servers : this.defaultServers,
      tools: opts?.tools !== undefined ? opts.tools : this.defaultTools,
      hideSensitive:
        opts?.hideSensitive !== undefined ? opts.hideSensitive : this.defaultHideSensitive,
    };
  }

  private resolveMcpPath(options: { profileId?: string; profileSlug?: string } = {}): string {
    const id = options.profileId?.trim();
    if (id) return `/v1/p/${encodeURIComponent(id)}`;
    const slug = options.profileSlug?.trim();
    if (slug) return `/mcp/${encodeURIComponent(slug)}`;
    if (this.defaultProfileId) return `/v1/p/${encodeURIComponent(this.defaultProfileId)}`;
    if (this.defaultProfileSlug) return `/mcp/${encodeURIComponent(this.defaultProfileSlug)}`;
    return "/mcp";
  }

  private resolveRestToolsBasePath(
    options: { profileId?: string; profileSlug?: string } = {},
  ): string {
    const id = options.profileId?.trim();
    if (id) return `/v1/p/${encodeURIComponent(id)}`;
    const slug = options.profileSlug?.trim();
    if (slug) return `/mcp/${encodeURIComponent(slug)}`;
    if (this.defaultProfileId) return `/v1/p/${encodeURIComponent(this.defaultProfileId)}`;
    if (this.defaultProfileSlug) return `/mcp/${encodeURIComponent(this.defaultProfileSlug)}`;
    throw new SmartMcpError(
      "profileSlug or profileId is required for REST tool routes (/mcp/{profileSlug}/tools or /v1/p/{profileId}/tools); pass profileSlug/profileId or use JSON-RPC listTools()/callTool() on /mcp.",
      { status: 400, code: "profile_required", retryable: false },
    );
  }

  /** Returns the resolved SmartMCP Streamable HTTP URL with optional narrowing query parameters. */
  getMcpUrl(options: NarrowingOptions & { profileSlug?: string; profileId?: string } = {}): string {
    const basePath = this.resolveMcpPath(options);
    const search = new URLSearchParams();
    appendNarrowingParams(search, this.resolveNarrowing(options));
    const qs = search.toString();
    return `${this.baseUrl}${basePath}${qs ? `?${qs}` : ""}`;
  }

  private async resolveBearerToken(): Promise<string | null> {
    if (this.#tokenProvider) {
      const provided = (await this.#tokenProvider()).trim();
      if (provided.length > 0) return provided;
    }
    return this.#bearerToken;
  }

  private async buildHeaders(
    method: string,
    url: string,
    extra?: Record<string, string>,
  ): Promise<Record<string, string>> {
    const headers: Record<string, string> = {
      ...this.defaultHeaders,
      ...(this.surface ? { "X-SmartMCP-Surface": this.surface } : {}),
      ...(this.actingUser ? { "X-SmartMCP-Acting-User": this.actingUser } : {}),
      ...(this.validationMode ? { "X-SmartMCP-Validation-Mode": this.validationMode } : {}),
      ...(extra ?? {}),
    };

    const hasAuth = Object.keys(headers).some((k) => k.toLowerCase() === "authorization");
    let resolvedAccessToken: string | null = null;
    let explicitScheme: "Bearer" | "DPoP" | null = null;
    if (!hasAuth) {
      const token = await this.resolveBearerToken();
      if (token) {
        const schemeMatch = /^(Bearer|DPoP)\s+(.+)$/i.exec(token);
        if (schemeMatch) {
          explicitScheme = schemeMatch[1]?.toLowerCase() === "dpop" ? "DPoP" : "Bearer";
          resolvedAccessToken = schemeMatch[2]?.trim() || null;
        } else {
          resolvedAccessToken = token;
        }
      }
    } else {
      const existingAuth = hasHeaderValue(headers, "authorization");
      const schemeMatch = existingAuth ? /^(Bearer|DPoP)\s+(.+)$/i.exec(existingAuth) : null;
      resolvedAccessToken = schemeMatch?.[2]?.trim() || null;
    }

    const hasDpop = Object.keys(headers).some((k) => k.toLowerCase() === "dpop");
    let hasEffectiveDpop = hasDpop;
    if (!hasDpop && this.#dpopProofProvider) {
      const proof = (
        await this.#dpopProofProvider({
          method,
          url,
          accessToken: resolvedAccessToken,
          ...(this.activeDpopNonce !== null ? { nonce: this.activeDpopNonce } : {}),
        })
      ).trim();
      if (proof.length > 0) {
        headers.DPoP = proof;
        hasEffectiveDpop = true;
      }
    }

    if (!hasAuth && resolvedAccessToken) {
      // RFC 9449 §7.1: DPoP-bound OAuth access tokens MUST use the `DPoP` scheme when accompanied
      // by a DPoP proof; SmartMCP `smcp_` API keys always remain `Bearer`.
      const isApiKey = resolvedAccessToken.startsWith("smcp_");
      const scheme = explicitScheme ?? (hasEffectiveDpop && !isApiKey ? "DPoP" : "Bearer");
      headers.Authorization = `${scheme} ${resolvedAccessToken}`;
    }

    return headers;
  }

  /**
   * Resolves authentication and governance headers (including dynamic `tokenProvider` and
   * `dpopProofProvider`) for passing directly into external MCP transports such as
   * OpenAI Agents SDK `MCPServerStreamableHttp` or native MCP clients.
   */
  async getAuthHeaders(
    input: { method?: string; url?: string } = {},
  ): Promise<Record<string, string>> {
    const method = (input.method ?? "POST").toUpperCase();
    const url = input.url ?? this.getMcpUrl();
    return this.buildHeaders(method, url, {
      "MCP-Protocol-Version": this.protocolVersion,
    });
  }

  private async fetchWithTimeoutAndRetry(
    url: string,
    init: {
      method: string;
      headersFactory: () => Promise<Record<string, string>>;
      body?: string;
      allow503Retry?: boolean;
    },
    userSignal?: AbortSignal,
  ): Promise<Response> {
    let attempt = 0;
    let dpopNonceRetried = false;

    while (attempt <= this.maxRetries) {
      if (userSignal?.aborted) {
        throw abortError(userSignal);
      }

      const headers = await init.headersFactory();
      if (userSignal?.aborted) {
        throw abortError(userSignal);
      }

      const attemptController = new AbortController();
      let timedOut = false;
      let timer: ReturnType<typeof setTimeout> | undefined;
      const onUserAbort = () => {
        attemptController.abort(userSignal?.reason);
      };
      if (userSignal) {
        userSignal.addEventListener("abort", onUserAbort, { once: true });
      }
      if (this.timeoutMs > 0) {
        timer = setTimeout(() => {
          timedOut = true;
          attemptController.abort(
            new SmartMcpError(`SmartMCP request timed out after ${this.timeoutMs}ms`, {
              status: 408,
              code: "timeout",
              retryable: true,
            }),
          );
        }, this.timeoutMs);
      }

      let response: Response;
      try {
        response = await this.fetchImpl(url, {
          method: init.method,
          headers,
          body: init.body,
          redirect: "error",
          signal: attemptController.signal,
        });
      } catch (err) {
        if (timedOut) {
          throw new SmartMcpError(`SmartMCP request timed out after ${this.timeoutMs}ms`, {
            status: 408,
            code: "timeout",
            retryable: true,
          });
        }
        throw err;
      } finally {
        if (timer !== undefined) clearTimeout(timer);
        userSignal?.removeEventListener("abort", onUserAbort);
      }

      // RFC 9449 §9: always persist server-rotated `DPoP-Nonce` headers for subsequent proofs.
      const serverDpopNonce = response.headers.get("dpop-nonce")?.trim();
      if (serverDpopNonce) {
        this.activeDpopNonce = serverDpopNonce;
      }

      // RFC 9449 §9: retry once with fresh `jti` + server `nonce` on 401 `use_dpop_nonce` challenge.
      if (
        response.status === 401 &&
        serverDpopNonce &&
        !dpopNonceRetried &&
        this.#dpopProofProvider
      ) {
        const wwwAuth = response.headers.get("www-authenticate") ?? "";
        let isUseDpopNonce =
          /\bDPoP\b/i.test(wwwAuth) && /\berror\s*=\s*"?use_dpop_nonce"?/i.test(wwwAuth);
        if (!isUseDpopNonce && typeof response.clone === "function") {
          try {
            const rawBody = await response.clone().text();
            if (rawBody.includes("use_dpop_nonce")) {
              const parsed = JSON.parse(rawBody) as unknown;
              if (
                isRecord(parsed) &&
                (parsed.error === "use_dpop_nonce" || parsed.code === "use_dpop_nonce")
              ) {
                isUseDpopNonce = true;
              }
            }
          } catch {
            // Non-JSON 401 body; do not treat as a DPoP nonce challenge.
          }
        }
        if (isUseDpopNonce) {
          dpopNonceRetried = true;
          await response.body?.cancel().catch(() => {});
          continue;
        }
      }

      const shouldRetry =
        attempt < this.maxRetries &&
        (response.status === 429 ||
          (response.status === 503 &&
            canRetry503({
              method: init.method,
              headers,
              allow503Retry: init.allow503Retry,
            })));
      if (shouldRetry) {
        const retryAfterMs =
          parseRetryAfterHeaderMs(response.headers.get("retry-after")) ??
          Math.min(250 * 2 ** attempt, 5000);
        await response.body?.cancel().catch(() => {});
        await sleepWithSignal(retryAfterMs, userSignal);
        attempt += 1;
        continue;
      }

      return response;
    }

    throw new SmartMcpError("SmartMCP request exceeded retry budget.", {
      status: 503,
      code: "retry_exhausted",
      retryable: true,
    });
  }

  private async requestJson<T>(
    path: string,
    init: {
      method?: "GET" | "POST" | "PATCH" | "DELETE";
      headers?: Record<string, string>;
      body?: unknown;
      signal?: AbortSignal;
    } = {},
  ): Promise<{ data: T; response: Response }> {
    const method = init.method ?? "GET";
    const fullUrl = `${this.baseUrl}${path}`;
    const extraHeaders: Record<string, string> = {
      Accept: "application/json",
      ...(init.body !== undefined ? { "Content-Type": "application/json" } : {}),
      ...(init.headers ?? {}),
    };

    const response = await this.fetchWithTimeoutAndRetry(
      fullUrl,
      {
        method,
        headersFactory: () => this.buildHeaders(method, fullUrl, extraHeaders),
        body: init.body !== undefined ? JSON.stringify(init.body) : undefined,
      },
      init.signal,
    );
    const payload = await parseJsonOrSsePayload(response);
    if (!response.ok) {
      throwSmartMcpResponseError(response, payload, `SmartMCP ${method} ${path} failed`);
    }
    return { data: payload as T, response };
  }

  private async rpc<T>(
    method: string,
    params?: Record<string, unknown>,
    options: {
      profileSlug?: string;
      profileId?: string;
      toolName?: string;
      narrowing?: NarrowingOptions;
      captureSession?: boolean;
      allow503Retry?: boolean;
      signal?: AbortSignal;
    } = {},
  ): Promise<T> {
    const basePath = this.resolveMcpPath({
      profileSlug: options.profileSlug,
      profileId: options.profileId,
    });
    const search = new URLSearchParams();
    appendNarrowingParams(search, this.resolveNarrowing(options.narrowing));
    const qs = search.toString();
    const urlPath = qs ? `${basePath}?${qs}` : basePath;
    const fullUrl = `${this.baseUrl}${urlPath}`;

    const extraHeaders: Record<string, string> = {
      Accept: "application/json, text/event-stream",
      "Content-Type": "application/json",
      "MCP-Protocol-Version": this.protocolVersion,
      "Mcp-Method": method,
      ...(options.toolName ? { "Mcp-Name": encodeSep2243McpName(options.toolName) } : {}),
      ...(this.activeSessionId ? { "Mcp-Session-Id": this.activeSessionId } : {}),
    };

    const id = this.nextRpcId;
    this.nextRpcId += 1;

    const response = await this.fetchWithTimeoutAndRetry(
      fullUrl,
      {
        method: "POST",
        headersFactory: () => this.buildHeaders("POST", fullUrl, extraHeaders),
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          ...(params !== undefined ? { params } : {}),
        }),
        allow503Retry: options.allow503Retry,
      },
      options.signal,
    );

    const returnedSession = response.headers.get("mcp-session-id")?.trim();
    if (returnedSession) {
      this.activeSessionId = returnedSession;
    }

    const payload = await parseJsonOrSsePayload(response);
    if (!response.ok) {
      throwSmartMcpResponseError(response, payload, `MCP ${method} failed`);
    }

    if (isRecord(payload) && isRecord(payload.error)) {
      throwSmartMcpResponseError(response, payload, `MCP ${method} returned JSON-RPC error`);
    }

    const result = isRecord(payload) && "result" in payload ? payload.result : payload;
    if (options.captureSession && isRecord(result)) {
      return { ...result, sessionId: this.activeSessionId } as T;
    }
    return result as T;
  }

  /** Perform the MCP `2026-07-28` Streamable HTTP `initialize` handshake and persist `Mcp-Session-Id`. */
  async initialize(
    options: {
      capabilities?: Record<string, unknown>;
      profileSlug?: string;
      profileId?: string;
      signal?: AbortSignal;
    } = {},
  ): Promise<McpInitializeResult> {
    return this.rpc<McpInitializeResult>(
      "initialize",
      {
        protocolVersion: this.protocolVersion,
        capabilities: options.capabilities ?? {},
        clientInfo: this.clientInfo,
      },
      {
        profileSlug: options.profileSlug,
        profileId: options.profileId,
        captureSession: true,
        signal: options.signal,
      },
    );
  }

  /** List available MCP tools via JSON-RPC `tools/list`. */
  async listTools(
    options: NarrowingOptions &
      RequestControlOptions & {
        cursor?: string;
        profileSlug?: string;
        profileId?: string;
      } = {},
  ): Promise<McpListToolsResult> {
    const params = options.cursor ? { cursor: options.cursor } : undefined;
    const result = await this.rpc<McpListToolsResult>("tools/list", params, {
      profileSlug: options.profileSlug,
      profileId: options.profileId,
      narrowing: options,
      signal: options.signal,
    });
    return {
      tools: Array.isArray(result?.tools) ? result.tools : [],
      ...(result?.nextCursor ? { nextCursor: result.nextCursor } : {}),
    };
  }

  /** Invoke a tool via MCP `2026-07-28` JSON-RPC `tools/call`. */
  async callTool(
    name: string,
    args: Record<string, unknown> = {},
    options: CallToolOptions = {},
  ): Promise<McpToolCallResult> {
    const params: Record<string, unknown> = {
      name,
      arguments: args,
    };
    if (typeof options.maxResponseTokens === "number") {
      params.maxResponseTokens = options.maxResponseTokens;
    }
    if (options.requestState) {
      params.requestState = options.requestState;
    }
    if (options.inputResponses) {
      params.inputResponses = options.inputResponses;
    }
    const meta: Record<string, unknown> = {};
    if (options.idempotencyKey) {
      meta["io.smartmcp/idempotencyKey"] = options.idempotencyKey;
    }
    if (options.clientCapabilities) {
      meta["io.modelcontextprotocol/clientCapabilities"] = options.clientCapabilities;
    }
    if (Object.keys(meta).length > 0) {
      params._meta = meta;
    }
    return this.rpc<McpToolCallResult>("tools/call", params, {
      profileSlug: options.profileSlug,
      profileId: options.profileId,
      toolName: name,
      narrowing: options,
      allow503Retry: Boolean(options.idempotencyKey?.trim()),
      signal: options.signal,
    });
  }

  /** Query MCP `2026-07-28` `server/discover` capabilities, negotiated extensions, and instructions. */
  async discoverServer(
    options: RequestControlOptions & {
      profileSlug?: string;
      profileId?: string;
    } = {},
  ): Promise<McpServerDiscoverResult> {
    return this.rpc<McpServerDiscoverResult>(
      "server/discover",
      {},
      {
        profileSlug: options.profileSlug,
        profileId: options.profileId,
        signal: options.signal,
      },
    );
  }

  /** Poll an MCP `2026-07-28` `io.modelcontextprotocol/tasks` handle via `tasks/get`. */
  async getTask(
    taskId: string,
    options: RequestControlOptions & {
      profileSlug?: string;
      profileId?: string;
    } = {},
  ): Promise<McpTaskResult> {
    const cleanId = taskId.trim();
    if (!cleanId) {
      throw new SmartMcpError("taskId must be non-empty.", {
        status: 400,
        code: "invalid_params",
        retryable: false,
      });
    }
    return this.rpc<McpTaskResult>(
      "tasks/get",
      { taskId: cleanId },
      {
        profileSlug: options.profileSlug,
        profileId: options.profileId,
        signal: options.signal,
      },
    );
  }

  /** Resolve an input-required MRTR task via `tasks/update` (requires `api:admin` / `mcp:admin`). */
  async updateTask(
    taskId: string,
    input: McpUpdateTaskInput & RequestControlOptions = {},
  ): Promise<McpTaskResult> {
    const cleanId = taskId.trim();
    if (!cleanId) {
      throw new SmartMcpError("taskId must be non-empty.", {
        status: 400,
        code: "invalid_params",
        retryable: false,
      });
    }
    const params: Record<string, unknown> = { taskId: cleanId };
    if (input.action !== undefined) params.action = input.action;
    if (input.inputResponses !== undefined) params.inputResponses = input.inputResponses;
    if (input.reason !== undefined) params.reason = input.reason;
    return this.rpc<McpTaskResult>("tasks/update", params, {
      profileSlug: input.profileSlug,
      profileId: input.profileId,
      signal: input.signal,
    });
  }

  /** Cooperatively cancel an active task via `tasks/cancel`. */
  async cancelTask(
    taskId: string,
    options: RequestControlOptions & {
      profileSlug?: string;
      profileId?: string;
    } = {},
  ): Promise<McpTaskResult> {
    const cleanId = taskId.trim();
    if (!cleanId) {
      throw new SmartMcpError("taskId must be non-empty.", {
        status: 400,
        code: "invalid_params",
        retryable: false,
      });
    }
    return this.rpc<McpTaskResult>(
      "tasks/cancel",
      { taskId: cleanId },
      {
        profileSlug: options.profileSlug,
        profileId: options.profileId,
        signal: options.signal,
      },
    );
  }

  /** List accessible MCP resources via `resources/list`. */
  async listResources(
    options: RequestControlOptions & {
      cursor?: string;
      profileSlug?: string;
      profileId?: string;
    } = {},
  ): Promise<McpListResourcesResult> {
    const params = options.cursor ? { cursor: options.cursor } : undefined;
    const result = await this.rpc<McpListResourcesResult>("resources/list", params, {
      profileSlug: options.profileSlug,
      profileId: options.profileId,
      signal: options.signal,
    });
    return {
      resources: Array.isArray(result?.resources) ? result.resources : [],
      ...(result?.nextCursor ? { nextCursor: result.nextCursor } : {}),
      ...(result?._meta ? { _meta: result._meta } : {}),
    };
  }

  /** Read an MCP resource URI (`smartmcp://...`, `skill://...`, `ui://...`) via `resources/read`. */
  async readResource(
    uri: string,
    options: RequestControlOptions & {
      profileSlug?: string;
      profileId?: string;
    } = {},
  ): Promise<McpReadResourceResult> {
    const cleanUri = uri.trim();
    if (!cleanUri) {
      throw new SmartMcpError("uri must be non-empty.", {
        status: 400,
        code: "invalid_params",
        retryable: false,
      });
    }
    const result = await this.rpc<McpReadResourceResult>(
      "resources/read",
      { uri: cleanUri },
      {
        profileSlug: options.profileSlug,
        profileId: options.profileId,
        toolName: cleanUri,
        signal: options.signal,
      },
    );
    return {
      contents: Array.isArray(result?.contents) ? result.contents : [],
      ...(result?._meta ? { _meta: result._meta } : {}),
    };
  }

  /** List SEP-2640 skills available on the profile via `skills/list`. */
  async listSkills(
    options: RequestControlOptions & {
      cursor?: string;
      category?: string;
      limit?: number;
      profileSlug?: string;
      profileId?: string;
    } = {},
  ): Promise<McpListSkillsResult> {
    const params: Record<string, unknown> = {};
    if (options.cursor) params.cursor = options.cursor;
    if (options.category) params.category = options.category;
    if (typeof options.limit === "number") params.limit = options.limit;
    const result = await this.rpc<McpListSkillsResult>(
      "skills/list",
      Object.keys(params).length > 0 ? params : undefined,
      {
        profileSlug: options.profileSlug,
        profileId: options.profileId,
        signal: options.signal,
      },
    );
    return {
      ...result,
      skills: Array.isArray(result?.skills) ? result.skills : [],
    };
  }

  /** Fetch a SEP-2640 skill manifest and `SKILL.md` markdown content via `skills/get`. */
  async getSkill(input: McpGetSkillInput & RequestControlOptions): Promise<McpGetSkillResult> {
    const slug = input.slug?.trim();
    const uri = input.uri?.trim();
    if (!slug && !uri) {
      throw new SmartMcpError("Provide either slug or uri for getSkill().", {
        status: 400,
        code: "invalid_params",
        retryable: false,
      });
    }
    const params: Record<string, unknown> = {};
    if (slug) params.slug = slug;
    if (uri) params.uri = uri;
    return this.rpc<McpGetSkillResult>("skills/get", params, {
      profileSlug: input.profileSlug,
      profileId: input.profileId,
      signal: input.signal,
    });
  }

  /** Terminate the active MCP Streamable HTTP session via `DELETE` with `Mcp-Session-Id`. */
  async deleteSession(
    options: RequestControlOptions & {
      profileSlug?: string;
      profileId?: string;
      sessionId?: string;
    } = {},
  ): Promise<void> {
    const sid = options.sessionId?.trim() || this.activeSessionId;
    const basePath = this.resolveMcpPath({
      profileSlug: options.profileSlug,
      profileId: options.profileId,
    });
    const fullUrl = `${this.baseUrl}${basePath}`;
    const extraHeaders: Record<string, string> = {
      "MCP-Protocol-Version": this.protocolVersion,
      ...(sid ? { "Mcp-Session-Id": sid } : {}),
    };

    try {
      const response = await this.fetchWithTimeoutAndRetry(
        fullUrl,
        {
          method: "DELETE",
          headersFactory: () => this.buildHeaders("DELETE", fullUrl, extraHeaders),
        },
        options.signal,
      );
      if (
        response.status === 204 ||
        response.status === 202 ||
        response.status === 200 ||
        response.status === 404 ||
        response.status === 405 ||
        response.status === 410
      ) {
        await response.body?.cancel().catch(() => {});
        return;
      }
      const payload = await parseJsonOrSsePayload(response);
      if (!response.ok) {
        throwSmartMcpResponseError(response, payload, `MCP DELETE ${basePath} failed`);
      }
    } finally {
      if (!options.sessionId || options.sessionId === this.activeSessionId) {
        this.activeSessionId = null;
      }
    }
  }

  /** Alias for `deleteSession()` terminating the active `Mcp-Session-Id`. */
  async close(
    options: RequestControlOptions & {
      profileSlug?: string;
      profileId?: string;
      sessionId?: string;
    } = {},
  ): Promise<void> {
    return this.deleteSession(options);
  }

  /**
   * Fetch profile tools via `GET /mcp/{profileSlug}/tools?format=...` or
   * `GET /v1/p/{profileId}/tools?format=...`.
   * Supports `"mcp"`, `"openai"`, `"anthropic"`, and `"gemini"`.
   */
  async getTools(
    format: RestToolsFormat = "mcp",
    options: GetToolsOptions = {},
  ): Promise<RestToolsResponse> {
    const base = this.resolveRestToolsBasePath(options);
    const search = new URLSearchParams();
    search.set("format", format);
    if (options.deferTools !== undefined) {
      search.set("defer_tools", String(options.deferTools));
    }
    appendNarrowingParams(search, this.resolveNarrowing(options));

    const { data } = await this.requestJson<Record<string, unknown>>(
      `${base}/tools?${search.toString()}`,
      { signal: options.signal },
    );
    const tools = Array.isArray(data?.tools) ? (data.tools as Record<string, unknown>[]) : [];
    return {
      format,
      tools,
      profileSlug:
        typeof data?.profileSlug === "string"
          ? data.profileSlug
          : (options.profileSlug ?? this.defaultProfileSlug),
      profileId:
        typeof data?.profileId === "string"
          ? data.profileId
          : (options.profileId ?? this.defaultProfileId),
      ...(typeof data?.deferTools === "boolean" ? { deferTools: data.deferTools } : {}),
      ...(typeof data?.count === "number" ? { count: data.count } : {}),
      raw: data,
    };
  }

  /** Execute a tool via REST `POST .../tools/{toolName}/call`. */
  async executeTool(
    toolName: string,
    args: Record<string, unknown> = {},
    options: ExecuteToolOptions = {},
  ): Promise<ExecuteToolResponse> {
    const base = this.resolveRestToolsBasePath(options);
    const search = new URLSearchParams();
    appendNarrowingParams(search, this.resolveNarrowing(options));
    const qs = search.toString();
    const path = `${base}/tools/${encodeURIComponent(toolName)}/call${qs ? `?${qs}` : ""}`;

    const body: Record<string, unknown> = { arguments: args };
    if (typeof options.maxResponseTokens === "number") {
      body.max_response_tokens = options.maxResponseTokens;
    }
    if (options.idempotencyKey) {
      body.idempotency_key = options.idempotencyKey;
    }

    const { data } = await this.requestJson<ExecuteToolResponse>(path, {
      method: "POST",
      headers: options.idempotencyKey ? { "Idempotency-Key": options.idempotencyKey } : undefined,
      body,
      signal: options.signal,
    });
    return data;
  }

  /**
   * Build a Vercel AI SDK-compatible tool map (`{ [toolName]: { description, inputSchema, execute } }`)
   * backed by `?format=mcp`. Re-exported identically from `@smartmcp/sdk/vercel`.
   */
  async toVercelAiTools<TSchema = VercelAiJsonSchema>(
    options: VercelAiToolsOptions<TSchema> = {},
  ): Promise<Record<string, VercelAiTool<TSchema>>> {
    return toVercelAiTools(this, options);
  }

  /** List workspace profiles via `GET /api/v1/profiles`. */
  async listProfiles(
    options: RequestControlOptions & { profileId?: string } = {},
  ): Promise<ProfileRecord[]> {
    const search = new URLSearchParams();
    if (options.profileId) search.set("profileId", options.profileId);
    const qs = search.toString();
    const { data } = await this.requestJson<{ profiles?: ProfileRecord[] }>(
      `/api/v1/profiles${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return Array.isArray(data?.profiles) ? data.profiles : [];
  }

  /** Create a new SmartMCP profile via `POST /api/v1/profiles`. */
  async createProfile(
    input: CreateProfileInput,
    options: RequestControlOptions = {},
  ): Promise<ProfileRecord> {
    const { data } = await this.requestJson<{ profile: ProfileRecord }>("/api/v1/profiles", {
      method: "POST",
      body: input,
      signal: options.signal,
    });
    return data.profile;
  }

  /** List MRTR human-in-the-loop approval requests via `GET /api/v1/approvals/mrtr`. */
  async listApprovals(
    options: RequestControlOptions & {
      profileId?: string;
      status?: "pending" | "approved" | "denied" | "expired";
    } = {},
  ): Promise<MrtrApprovalRecord[]> {
    const search = new URLSearchParams();
    if (options.profileId) search.set("profileId", options.profileId);
    if (options.status) search.set("status", options.status);
    const qs = search.toString();
    const { data } = await this.requestJson<{ approvals?: MrtrApprovalRecord[] }>(
      `/api/v1/approvals/mrtr${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return Array.isArray(data?.approvals) ? data.approvals : [];
  }

  /** Approve or deny a pending MRTR approval request via `POST /api/v1/approvals/mrtr`. */
  async decideApproval(
    input: DecideApprovalInput,
    options: RequestControlOptions = {},
  ): Promise<DecideApprovalResponse> {
    const { data } = await this.requestJson<DecideApprovalResponse>("/api/v1/approvals/mrtr", {
      method: "POST",
      body: input,
      signal: options.signal,
    });
    return data;
  }

  /** Poll `GET /api/v1/approvals/mrtr` until the specified MRTR approval exits `"pending"`. */
  async waitForApproval(
    approvalId: string,
    options: WaitForApprovalOptions = {},
  ): Promise<MrtrApprovalRecord> {
    const intervalMs = options.intervalMs ?? 1500;
    const timeoutMs = options.timeoutMs ?? 300_000;
    const deadline = Date.now() + timeoutMs;

    while (true) {
      if (options.signal?.aborted) {
        throw abortError(options.signal);
      }
      let nextDelayMs = intervalMs;
      try {
        const approvals = await this.listApprovals({
          profileId: options.profileId,
          signal: options.signal,
        });
        const match = approvals.find((item) => item.id === approvalId);
        if (match && match.status !== "pending") {
          return match;
        }
      } catch (err) {
        if (err instanceof SmartMcpRateLimitError) {
          nextDelayMs = Math.max((err.retryAfterSec ?? 1) * 1000, intervalMs);
        } else {
          throw err;
        }
      }

      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new SmartMcpError(`Timed out waiting for MRTR approval ${approvalId}`, {
          status: 408,
          code: "approval_wait_timeout",
          retryable: true,
        });
      }
      await sleepWithSignal(Math.min(nextDelayMs, remainingMs), options.signal);
    }
  }

  /** List workspace connector access requests via `GET /api/v1/access-requests`. */
  async listAccessRequests(
    options: ListAccessRequestsOptions = {},
  ): Promise<AccessRequestRecord[]> {
    const search = new URLSearchParams();
    if (options.status) search.set("status", options.status);
    if (options.profileId) search.set("profileId", options.profileId);
    const qs = search.toString();
    const { data } = await this.requestJson<{ requests?: AccessRequestRecord[] }>(
      `/api/v1/access-requests${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return Array.isArray(data?.requests) ? data.requests : [];
  }

  /** Submit a connector/scope access request via `POST /api/v1/access-requests`. */
  async createAccessRequest(
    input: CreateAccessRequestInput,
    options: RequestControlOptions = {},
  ): Promise<AccessRequestRecord> {
    const { data } = await this.requestJson<{ request: AccessRequestRecord }>(
      "/api/v1/access-requests",
      {
        method: "POST",
        body: input,
        signal: options.signal,
      },
    );
    return data.request;
  }

  /** Approve or deny a pending connector access request via `PATCH /api/v1/access-requests`. */
  async decideAccessRequest(
    input: DecideAccessRequestInput,
    options: RequestControlOptions = {},
  ): Promise<AccessRequestRecord> {
    const { data } = await this.requestJson<{ request: AccessRequestRecord }>(
      "/api/v1/access-requests",
      {
        method: "PATCH",
        body: input,
        signal: options.signal,
      },
    );
    return data.request;
  }

  /** List multi-agent delegation runs via `GET /api/v1/a2a/runs`. */
  async listDelegationRuns(
    options: ListDelegationRunsOptions = {},
  ): Promise<DelegationRunRecord[]> {
    const search = new URLSearchParams();
    if (options.profileId) search.set("profileId", options.profileId);
    if (options.status) search.set("status", options.status);
    if (typeof options.limit === "number") search.set("limit", String(options.limit));
    const qs = search.toString();
    const { data } = await this.requestJson<{ runs?: DelegationRunRecord[] }>(
      `/api/v1/a2a/runs${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return Array.isArray(data?.runs) ? data.runs : [];
  }

  /** Scan an untrusted skill or tool manifest via `POST /api/v1/skills/scan`. */
  async scanSkill(
    input: ScanSkillInput & { format: "sarif" },
    options?: RequestControlOptions,
  ): Promise<Record<string, unknown>>;
  async scanSkill(
    input: ScanSkillInput,
    options?: RequestControlOptions,
  ): Promise<SkillSecurityReport>;
  async scanSkill(
    input: ScanSkillInput,
    options: RequestControlOptions = {},
  ): Promise<SkillSecurityReport | Record<string, unknown>> {
    const { data } = await this.requestJson<
      { report?: SkillSecurityReport } & Record<string, unknown>
    >("/api/v1/skills/scan", {
      method: "POST",
      body: input,
      signal: options.signal,
    });
    if (input.format === "sarif") {
      return data;
    }
    return data.report ?? (data as unknown as SkillSecurityReport);
  }

  /** List inbound SaaS triggers & auth configs for a profile via `GET /api/v1/triggers`. */
  async listTriggers(options: ListTriggersOptions = {}): Promise<ListTriggersResponse> {
    const search = new URLSearchParams();
    if (options.profileId) search.set("profileId", options.profileId);
    const qs = search.toString();
    const { data } = await this.requestJson<ListTriggersResponse>(
      `/api/v1/triggers${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return {
      profileId: data?.profileId ?? null,
      triggers: Array.isArray(data?.triggers) ? data.triggers : [],
      authConfigs: Array.isArray(data?.authConfigs) ? data.authConfigs : [],
    };
  }

  /** Create a governed inbound SaaS trigger via `POST /api/v1/triggers`. */
  async createTrigger(
    input: CreateTriggerInput,
    options: RequestControlOptions = {},
  ): Promise<CreateTriggerResponse> {
    const { data } = await this.requestJson<CreateTriggerResponse>("/api/v1/triggers", {
      method: "POST",
      body: input,
      signal: options.signal,
    });
    return data;
  }

  /** Delete an inbound SaaS trigger via `DELETE /api/v1/triggers?id={triggerId}`. */
  async deleteTrigger(
    triggerId: string,
    options: RequestControlOptions = {},
  ): Promise<DeleteTriggerResponse> {
    const { data } = await this.requestJson<DeleteTriggerResponse>(
      `/api/v1/triggers?id=${encodeURIComponent(triggerId)}`,
      {
        method: "DELETE",
        signal: options.signal,
      },
    );
    return data;
  }

  /** Retrieve metered Net Token ROI telemetry via `GET /api/v1/analytics/net-roi`. */
  async getNetRoi(options: GetNetRoiOptions = {}): Promise<NetRoiReport> {
    const search = new URLSearchParams();
    if (typeof options.days === "number") search.set("days", String(options.days));
    if (options.profileId) search.set("profileId", options.profileId);
    const qs = search.toString();
    const { data } = await this.requestJson<NetRoiReport>(
      `/api/v1/analytics/net-roi${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return data;
  }

  /** Fetch workspace/profile live topology configuration via `GET /api/v1/topology`. */
  async getTopology(options: GetTopologyOptions = {}): Promise<TopologyConfiguration> {
    const search = new URLSearchParams();
    if (options.profileId) search.set("profileId", options.profileId);
    const qs = search.toString();
    const { data } = await this.requestJson<TopologyConfiguration>(
      `/api/v1/topology${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return data;
  }

  /** Create a hosted SmartMCP Connect Link (`POST /api/v1/connect-links`) for end-user OAuth onboarding. */
  async createConnectLink(
    input: CreateConnectLinkInput,
    options: RequestControlOptions = {},
  ): Promise<CreateConnectLinkResponse> {
    const { data } = await this.requestJson<CreateConnectLinkResponse>("/api/v1/connect-links", {
      method: "POST",
      body: input,
      signal: options.signal,
    });
    return data;
  }

  /** List Connect Links via `GET /api/v1/connect-links`. */
  async listConnectLinks(options: ListConnectLinksOptions = {}): Promise<ListConnectLinksResponse> {
    const search = new URLSearchParams();
    if (options.profileId) search.set("profileId", options.profileId);
    if (options.status) search.set("status", options.status);
    if (typeof options.limit === "number") search.set("limit", String(options.limit));
    const qs = search.toString();
    const { data } = await this.requestJson<ListConnectLinksResponse>(
      `/api/v1/connect-links${qs ? `?${qs}` : ""}`,
      { signal: options.signal },
    );
    return {
      connectLinks: Array.isArray(data?.connectLinks) ? data.connectLinks : [],
    };
  }

  /** Fetch a single Connect Link status via `GET /api/v1/connect-links/{linkId}`. */
  async getConnectLink(
    linkId: string,
    options: RequestControlOptions = {},
  ): Promise<GetConnectLinkResponse> {
    const { data } = await this.requestJson<GetConnectLinkResponse>(
      `/api/v1/connect-links/${encodeURIComponent(linkId)}`,
      { signal: options.signal },
    );
    return data;
  }

  /**
   * Poll `GET /api/v1/connect-links/{linkId}` until `connectLink.status` becomes
   * `"completed"`, `"failed"`, or `"expired"`, honoring `Retry-After` on rate limits.
   */
  async waitForConnectLink(
    linkId: string,
    options: WaitForConnectLinkOptions = {},
  ): Promise<GetConnectLinkResponse> {
    const intervalMs = options.intervalMs ?? 1500;
    const timeoutMs = options.timeoutMs ?? 300_000;
    const deadline = Date.now() + timeoutMs;

    while (true) {
      if (options.signal?.aborted) {
        throw abortError(options.signal);
      }
      let nextDelayMs = intervalMs;
      try {
        const res = await this.getConnectLink(linkId, { signal: options.signal });
        if (
          res.connectLink &&
          TERMINAL_CONNECT_LINK_STATUSES.has(String(res.connectLink.status).toLowerCase())
        ) {
          return res;
        }
      } catch (err) {
        if (err instanceof SmartMcpRateLimitError) {
          nextDelayMs = Math.max((err.retryAfterSec ?? 1) * 1000, intervalMs);
        } else {
          throw err;
        }
      }

      const remainingMs = deadline - Date.now();
      if (remainingMs <= 0) {
        throw new SmartMcpError(`Timed out waiting for Connect Link ${linkId}`, {
          status: 408,
          code: "connect_link_timeout",
          retryable: true,
        });
      }
      await sleepWithSignal(Math.min(nextDelayMs, remainingMs), options.signal);
    }
  }

  /** Start an upstream server OAuth flow via `POST /api/v1/servers/{serverId}/oauth/connect`. */
  async startServerOAuth(
    serverId: string,
    input: StartServerOAuthInput = { autoDiscover: true },
    options: RequestControlOptions = {},
  ): Promise<StartServerOAuthResponse> {
    const body =
      "authorizationEndpoint" in input ? input : { autoDiscover: true as const, ...input };
    const { data } = await this.requestJson<StartServerOAuthResponse>(
      `/api/v1/servers/${encodeURIComponent(serverId)}/oauth/connect`,
      {
        method: "POST",
        body,
        signal: options.signal,
      },
    );
    return data;
  }

  /** Inspect upstream server OAuth grant/registration status via `GET /api/v1/servers/{serverId}/oauth/status`. */
  async getServerOAuthStatus(
    serverId: string,
    options: RequestControlOptions = {},
  ): Promise<ServerOAuthStatus> {
    const { data } = await this.requestJson<ServerOAuthStatus>(
      `/api/v1/servers/${encodeURIComponent(serverId)}/oauth/status`,
      { signal: options.signal },
    );
    return data;
  }

  /** Disconnect/revoke an upstream server OAuth grant via `DELETE /api/v1/servers/{serverId}/oauth/disconnect`. */
  async disconnectServerOAuth(
    serverId: string,
    options: DisconnectServerOAuthOptions = {},
  ): Promise<DisconnectServerOAuthResponse> {
    const search = new URLSearchParams();
    if (options.userId) search.set("userId", options.userId);
    if (options.reason) search.set("reason", options.reason);
    if (options.resetClient !== undefined) search.set("resetClient", String(options.resetClient));
    const qs = search.toString();
    const { data } = await this.requestJson<DisconnectServerOAuthResponse>(
      `/api/v1/servers/${encodeURIComponent(serverId)}/oauth/disconnect${qs ? `?${qs}` : ""}`,
      {
        method: "DELETE",
        signal: options.signal,
      },
    );
    return data;
  }
}

export type { ConnectLinkRecord, MrtrApprovalRecord };
