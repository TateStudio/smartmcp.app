export const SMARTMCP_PROTOCOL_VERSION = "2026-07-28" as const;
export const DEFAULT_SMARTMCP_BASE_URL = "https://smartmcp.app" as const;

export type RestToolsFormat = "mcp" | "openai" | "anthropic" | "gemini";
export type SmartMcpSurface = "local" | "cloud" | "shared_channel" | "api";
export type SmartMcpValidationMode = "jsonrpc" | "tool_result";

export interface SmartMcpClientInfo {
  name: string;
  version: string;
}

export interface SmartMcpClientOptions {
  /** Base origin for SmartMCP Cloud (default: https://smartmcp.app). */
  baseUrl?: string;
  /** Scoped SmartMCP API key (`smcp_...`) or OAuth 2.1 Bearer access token. Never pass raw upstream vendor secrets. */
  apiKey?: string;
  /** Alias for `apiKey` when using an OAuth 2.1 access token issued for SmartMCP. */
  accessToken?: string;
  /** Dynamic Bearer token callback invoked before each request. */
  tokenProvider?: () => Promise<string> | string;
  /**
   * RFC 9449 DPoP proof generator invoked per HTTP request (and re-invoked with a fresh `jti`
   * on retries or RFC 9449 §9 `DPoP-Nonce` challenges). When a non-empty proof is returned for a
   * non-API-key OAuth access token, the client sends `Authorization: DPoP <token>` per RFC 9449 §7.1.
   */
  dpopProofProvider?: (input: {
    method: string;
    url: string;
    accessToken?: string | null;
    nonce?: string | null;
  }) => Promise<string> | string;
  /** Optional profile slug (e.g. "engineering") used for `/mcp/{profileSlug}` and REST tool routes. */
  profileSlug?: string;
  /** Optional profile UUID used for `/v1/p/{profileId}` and `/v1/p/{profileId}/tools`. */
  profileId?: string;
  /** Optional execution surface header (`X-SmartMCP-Surface`) exposed to CEL as `ctx.surface`. */
  surface?: SmartMcpSurface;
  /** Optional steering user subject (`X-SmartMCP-Acting-User`) for shared-surface attribution. */
  actingUser?: string;
  /** Optional argument validation response mode (`X-SmartMCP-Validation-Mode`). */
  validationMode?: SmartMcpValidationMode;
  /** Default server slugs narrowed via `?servers=`. */
  defaultServers?: string[];
  /** Default tool names/globs narrowed via `?tools=`. */
  defaultTools?: string[];
  /** Enable response sensitive-key DLP redaction (`?hide_sensitive=true`) by default. */
  hideSensitive?: boolean;
  /** MCP protocol version header value (default: "2026-07-28"). */
  protocolVersion?: string;
  /** Per-attempt HTTP request timeout in milliseconds (default: 60000). */
  timeoutMs?: number;
  /** Maximum retries on HTTP 429 (and HTTP 503 for safe GET/HEAD, read-only RPCs, or idempotency-keyed calls) honoring `Retry-After` (default: 0). */
  maxRetries?: number;
  /** Client application name advertised during MCP `initialize` (default: "@smartmcp/sdk"). */
  clientName?: string;
  /** Client application version advertised during MCP `initialize` (default: "1.0.0"). */
  clientVersion?: string;
  /** Legacy alias overriding `clientName` and `clientVersion`. */
  clientInfo?: SmartMcpClientInfo;
  /** Optional extra headers merged onto outgoing requests. */
  defaultHeaders?: Record<string, string>;
  /** Custom `fetch` implementation for tests or non-global runtimes. */
  fetch?: typeof globalThis.fetch;
}

export interface RequestControlOptions {
  signal?: AbortSignal;
}

export interface McpToolAnnotations {
  title?: string;
  readOnlyHint?: boolean;
  destructiveHint?: boolean;
  idempotentHint?: boolean;
  openWorldHint?: boolean;
}

export interface McpToolDefinition {
  name: string;
  description?: string;
  inputSchema: Record<string, unknown>;
  annotations?: McpToolAnnotations;
}

export interface McpInitializeResult {
  protocolVersion: string;
  capabilities: Record<string, unknown>;
  serverInfo?: { name?: string; version?: string };
  instructions?: string;
  sessionId?: string | null;
}

export interface McpListToolsResult {
  tools: McpToolDefinition[];
  nextCursor?: string;
}

export interface McpServerDiscoverResult {
  protocolVersion: string;
  supportedVersions?: string[];
  serverInfo?: { name?: string; title?: string; version?: string };
  capabilities: Record<string, unknown>;
  instructions?: string;
  _meta?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface McpTaskResult {
  taskId: string;
  status: string;
  resultType?: string;
  statusMessage?: string;
  cancelRequested?: boolean;
  taskKind?: string;
  toolName?: string;
  tier?: string;
  approvalStatus?: string;
  approvalTier?: string;
  sideEffectClass?: string;
  allowAlwaysPermitted?: boolean;
  pollIntervalMs?: number;
  createdAt?: string;
  lastUpdatedAt?: string;
  ttlMs?: number;
  reason?: string;
  resolvedBy?: string;
  delegationRunId?: string;
  tainted?: boolean;
  taintSourceTool?: string;
  responsibleSub?: string;
  inputRequests?: Record<string, unknown>;
  elicitation?: Record<string, unknown>;
  result?: unknown;
  errorCode?: number;
  error?: Record<string, unknown>;
  protocolVersion?: string;
  [key: string]: unknown;
}

export interface McpUpdateTaskInput {
  action?: "approve" | "deny" | "approved" | "denied" | "allow" | "reject" | string;
  inputResponses?: Record<string, unknown>;
  reason?: string;
  profileSlug?: string;
  profileId?: string;
}

export interface McpResourceDescriptor {
  uri: string;
  name?: string;
  description?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface McpListResourcesResult {
  resources: McpResourceDescriptor[];
  nextCursor?: string;
  _meta?: Record<string, unknown>;
}

export interface McpResourceContent {
  uri: string;
  mimeType?: string;
  text?: string;
  blob?: string;
  sha256?: string;
  ttlMs?: number;
  cacheScope?: string;
  [key: string]: unknown;
}

export interface McpReadResourceResult {
  contents: McpResourceContent[];
  _meta?: Record<string, unknown>;
}

export interface McpSkillSummary {
  uri: string;
  slug: string;
  name: string;
  description: string;
  category?: string;
  version?: string;
  rootUri?: string;
  entryUri?: string;
  manifestSha256?: string;
  ttlMs?: number;
  cacheScope?: string;
  source?: string;
  trustStatus?: string;
  estimatedTokens?: number;
  frontmatter?: Record<string, unknown>;
  resources?: Array<Record<string, unknown>>;
  [key: string]: unknown;
}

export interface McpListSkillsResult {
  skills: McpSkillSummary[];
  nextCursor?: string;
  ttlMs?: number;
  cacheScope?: string;
  [key: string]: unknown;
}

export interface McpGetSkillInput {
  slug?: string;
  uri?: string;
  profileSlug?: string;
  profileId?: string;
}

export interface McpGetSkillResult {
  skill: Record<string, unknown>;
  content: string;
  ttlMs?: number;
  cacheScope?: string;
  [key: string]: unknown;
}

export interface McpContentItem {
  type: string;
  text?: string;
  uri?: string;
  name?: string;
  mimeType?: string;
  [key: string]: unknown;
}

export interface McpToolCallResult {
  content?: McpContentItem[];
  structuredContent?: unknown;
  isError?: boolean;
  resultType?: string;
  approvalRequired?: boolean;
  mrtrStatus?: string;
  approvalId?: string;
  approvalUrl?: string;
  requestState?: string;
  elicitation?: Record<string, unknown>;
  [key: string]: unknown;
}

export interface NarrowingOptions {
  servers?: string[];
  tools?: string[];
  hideSensitive?: boolean;
}

export interface CallToolOptions extends NarrowingOptions, RequestControlOptions {
  maxResponseTokens?: number;
  idempotencyKey?: string;
  profileSlug?: string;
  profileId?: string;
  requestState?: string;
  inputResponses?: Record<string, unknown>;
  clientCapabilities?: Record<string, unknown>;
}

export interface GetToolsOptions extends NarrowingOptions, RequestControlOptions {
  profileSlug?: string;
  profileId?: string;
  deferTools?: boolean;
}

export interface ExecuteToolOptions extends NarrowingOptions, RequestControlOptions {
  profileSlug?: string;
  profileId?: string;
  maxResponseTokens?: number;
  idempotencyKey?: string;
}

export interface RestToolsResponse<TTool = Record<string, unknown>> {
  format: RestToolsFormat;
  tools: TTool[];
  profileSlug?: string;
  profileId?: string;
  deferTools?: boolean;
  count?: number;
  raw?: Record<string, unknown>;
}

export interface ExecuteToolResponse {
  ok: boolean;
  tool: string;
  result?: McpToolCallResult;
  code?: number | string;
  message?: string;
  data?: unknown;
}

export interface ProfileRecord {
  id: string;
  tenantId: string;
  name: string;
  slug: string | null;
  isDefault?: boolean;
  defaultExposureMode: "native_progressive" | "meta_surface" | "hybrid" | string;
  defaultPolicyEffect: "allow" | "deny" | string;
  builtinMemoryEnabled: boolean;
  codeModeEnabled: boolean;
  maxResponseTokens: number;
  toolPrefix?: string | null;
  toolAliases?: Record<string, string>;
  endpointUrl?: string;
  vanityEndpointUrl?: string;
  createdAt?: string;
  updatedAt?: string | null;
  [key: string]: unknown;
}

export interface CreateProfileInput {
  name: string;
  slug?: string;
  isDefault?: boolean;
  defaultExposureMode?: "native_progressive" | "meta_surface" | "hybrid";
  defaultPolicyEffect?: "allow" | "deny";
  builtinMemoryEnabled?: boolean;
  codeModeEnabled?: boolean;
  maxResponseTokens?: number;
  toolPrefix?: string | null;
  toolAliases?: Record<string, string>;
}

export interface MrtrApprovalRecord {
  id: string;
  profileId: string;
  toolName: string;
  argsPreview?: unknown;
  argsSha256?: string;
  status: string;
  riskTier?: string;
  requestedBySub?: string | null;
  decidedByUserId?: string | null;
  decidedAt?: string | null;
  decisionReason?: string | null;
  taintContext?: unknown;
  juryReport?: unknown;
  expiresAt?: string;
  createdAt?: string;
  [key: string]: unknown;
}

export interface DecideApprovalInput {
  approvalId: string;
  decision: "approved" | "denied";
  reason?: string;
}

export interface DecideApprovalResponse {
  approval: MrtrApprovalRecord;
}

export interface WaitForApprovalOptions extends RequestControlOptions {
  profileId?: string;
  intervalMs?: number;
  timeoutMs?: number;
}

export interface AccessRequestRecord {
  id: string;
  profileId: string | null;
  requesterUserId: string;
  requesterEmail: string | null;
  serverId: string | null;
  catalogSlug: string | null;
  requestedScope: string | null;
  justification: string;
  status: "pending" | "approved" | "denied" | string;
  decidedByUserId: string | null;
  decidedAt: string | null;
  decisionNote: string | null;
  createdAt: string;
}

export interface ListAccessRequestsOptions extends RequestControlOptions {
  status?: "pending" | "approved" | "denied";
  profileId?: string;
}

export interface CreateAccessRequestInput {
  profileId?: string;
  serverId?: string;
  catalogSlug?: string;
  requestedScope?: string;
  justification: string;
}

export interface DecideAccessRequestInput {
  id: string;
  decision: "approved" | "denied";
  decisionNote?: string;
}

export type DelegationRunStatus =
  "working" | "input_required" | "completed" | "partial" | "failed" | "canceled";

export interface ListDelegationRunsOptions extends RequestControlOptions {
  profileId?: string;
  status?: DelegationRunStatus;
  limit?: number;
}

export interface DelegationRunRecord {
  id: string;
  profileId: string;
  mode: string;
  status: DelegationRunStatus | string;
  rootSub?: string;
  actChain?: string[];
  hopDepth?: number;
  briefTopicKey?: string | null;
  members?: Record<string, unknown>[];
  consensusSummary?: Record<string, unknown> | null;
  createdAt?: string;
  updatedAt?: string;
  expiresAt?: string;
}

export interface ScanSkillFile {
  path: string;
  content: string;
}

export interface ScanSkillInput {
  target?: string;
  content?: string;
  files?: ScanSkillFile[];
  format?: "json" | "sarif";
}

export interface SkillScanFinding {
  ruleId: string;
  category: string;
  owasp: string;
  severity: "low" | "medium" | "high" | "critical";
  file: string;
  title: string;
  message: string;
  remediation: string;
}

export interface SkillSecurityReport {
  target: string;
  riskScore: number;
  verdict: "safe" | "caution" | "high_risk" | "blocked";
  blocked: boolean;
  maxSeverity: "low" | "medium" | "high" | "critical" | null;
  strippedUnicodeCount: number;
  filesScanned: number;
  executableFilesScanned: number;
  owaspCategories: string[];
  findings: SkillScanFinding[];
}

export interface TriggerRecord {
  id: string;
  profileId: string;
  serverId: string | null;
  providerSlug: string;
  eventType: string;
  celFilter: string;
  targetMode: "sep3415_stream" | "webhook" | "openclaw_wakeup";
  webhookUrl: string | null;
  status: "active" | "paused";
  eventsReceived: number;
  lastTriggeredAt: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface AuthConfigRecord {
  id: string;
  profileId: string;
  providerSlug: string;
  mode: "managed_oauth" | "custom_oauth" | "api_key" | "bearer" | "basic" | "none";
  customClientId: string | null;
  scopes: string[];
  credentialRef: string | null;
  createdAt: string;
  updatedAt: string;
}

export interface ListTriggersOptions extends RequestControlOptions {
  profileId?: string;
}

export interface ListTriggersResponse {
  profileId: string | null;
  triggers: TriggerRecord[];
  authConfigs: AuthConfigRecord[];
}

export interface CreateTriggerInput {
  profileId: string;
  serverId?: string | null;
  providerSlug: string;
  eventType: string;
  celFilter?: string;
  targetMode?: "sep3415_stream" | "webhook" | "openclaw_wakeup";
  webhookUrl?: string | null;
}

export interface CreateTriggerResponse {
  trigger: TriggerRecord;
  ingressToken: string;
  ingressUrl: string;
  supportedEvents: string[];
}

export interface DeleteTriggerResponse {
  deletedId: string;
}

export interface GetNetRoiOptions extends RequestControlOptions {
  days?: number;
  profileId?: string;
}

export interface NetRoiReport {
  windowDays: number;
  estimateMethodology: Record<string, unknown>;
  summary: {
    totalCalls: number;
    errorCalls: number;
    cacheHits: number;
    discoveryCacheHits: number;
    discoveryCacheLookups: number;
    discoveryCacheHitRatePct: number | null;
    executionCacheHits: number;
    executionCacheLookups: number;
    executionCacheHitRatePct: number | null;
    policyDenies: number;
    injectionsBlocked: number;
    schemaTokensSaved: number;
    payloadTokensSaved: number;
    totalTokensSaved: number;
    rawTokensTotal: number;
    deliveredTokensTotal: number;
    estimatedUsdSaved: number;
    p50GatewayMs: number;
    p95GatewayMs: number;
    p99GatewayMs: number;
  };
  daily: Array<{
    day: string;
    calls: number;
    schemaSaved: number;
    payloadSaved: number;
    avgGatewayMs: number;
    cacheHits: number;
  }>;
  byMode: Array<{
    mode: string;
    calls: number;
    schemaSaved: number;
    payloadSaved: number;
    avgGatewayMs: number;
  }>;
  topTools: Array<{
    tool: string;
    calls: number;
    avgUpstreamMs: number;
    payloadSaved: number;
  }>;
}

export interface GetTopologyOptions extends RequestControlOptions {
  profileId?: string;
}

export interface TopologyConfiguration {
  tenantId: string;
  profiles: Array<{ id: string; name: string; builtinMemoryEnabled: boolean }>;
  clients: Array<{
    id: string;
    profileId: string;
    name: string;
    mode: string;
    dpopRequired?: boolean;
  }>;
  servers: Array<{
    id: string;
    profileId: string;
    name: string;
    displayName?: string;
    catalogSlug?: string;
    iconKey?: string;
    category?: string;
    authMode?: string;
    discoveryStatus?: string;
    userConnected?: boolean;
    vaultSealed?: boolean;
    transport: string;
    toolCount?: number;
    schemaTokens?: number;
  }>;
}

export type ConnectLinkStatus = "pending" | "completed" | "failed" | "expired";

export interface ConnectLinkRecord {
  id: string;
  profileId: string;
  serverId: string;
  url: string;
  connectUrl?: string;
  status: ConnectLinkStatus | string;
  authScope?: "user_delegated" | "shared_credential" | string;
  scopes?: string[];
  externalUserId?: string | null;
  returnTo?: string | null;
  expiresAt?: string;
  completedAt?: string | null;
  error?: string | null;
  createdAt?: string;
  [key: string]: unknown;
}

export interface CreateConnectLinkInput {
  profileId: string;
  serverId: string;
  authScope?: "user_delegated" | "shared_credential";
  scopes?: string[];
  externalUserId?: string;
  returnTo?: string;
  expiresInSec?: number;
}

export interface CreateConnectLinkResponse {
  connectLink: ConnectLinkRecord;
}

export interface ListConnectLinksOptions extends RequestControlOptions {
  profileId?: string;
  status?: ConnectLinkStatus;
  limit?: number;
}

export interface ListConnectLinksResponse {
  connectLinks: ConnectLinkRecord[];
}

export interface GetConnectLinkResponse {
  connectLink: ConnectLinkRecord;
}

export interface WaitForConnectLinkOptions extends RequestControlOptions {
  intervalMs?: number;
  timeoutMs?: number;
}

export type StartServerOAuthInput =
  | {
      autoDiscover?: true;
      authScope?: "user_delegated" | "shared_credential";
      manualClientId?: string;
      manualClientSecret?: string;
      resetClient?: boolean;
      scopes?: string[];
      returnTo?: string;
    }
  | {
      autoDiscover?: false;
      authorizationEndpoint: string;
      tokenEndpoint: string;
      expectedIssuer: string;
      clientId: string;
      clientSecret?: string;
      redirectUri?: string;
      providerResource?: string;
      scopes?: string[];
      returnTo?: string;
    };

export interface StartServerOAuthResponse {
  authorizationUrl: string;
  state: string;
  stateHash: string;
  providerResource: string;
  authMethod: string;
  registrationMode: string;
  scopes: string[];
  expiresAt: string;
}

export interface ServerOAuthStatus {
  serverId: string;
  profileId: string;
  slug: string;
  displayName: string | null;
  canonicalUri: string;
  transportType: string;
  authMode: string;
  authMethod: string;
  hasUserGrant: boolean;
  userGrantStatus: string | null;
  grantedScopes: string[];
  grantExpiresAt: string | null;
  providerAccountSub: string | null;
  hasSharedCredential: boolean;
  sharedAuthScheme: string | null;
  sharedExpiresAt: string | null;
  hasOAuthRegistration: boolean;
  registrationMode: string | null;
  oauthMetadata: Record<string, unknown> | null;
  lastOauthError: string | null;
  canCurrentUserConnect: boolean;
}

export interface DisconnectServerOAuthOptions extends RequestControlOptions {
  userId?: string;
  reason?: string;
  resetClient?: boolean;
}

export interface DisconnectServerOAuthResponse {
  revokedCount: number;
  resetClientsCount: number;
  clearedSharedCredentials: boolean;
  clearedSharedCredentialsCount: number;
  profileId: string;
  serverId: string;
}

export interface VercelAiJsonSchema {
  readonly [key: symbol]: unknown;
  readonly _type?: Record<string, unknown>;
  readonly jsonSchema: Record<string, unknown>;
  readonly validate: (
    value: unknown,
  ) => { success: true; value: Record<string, unknown> } | { success: false; error: Error };
}

export interface VercelAiTool<TSchema = VercelAiJsonSchema> {
  description: string;
  inputSchema: TSchema;
  execute: (args: Record<string, unknown>) => Promise<unknown>;
}

/** Nested tool definition for OpenAI Chat Completions (`/v1/chat/completions`). */
export interface OpenAiToolDefinition {
  type: "function";
  function: {
    name: string;
    description: string;
    parameters: Record<string, unknown>;
    strict?: boolean;
  };
  defer_loading?: boolean;
}

/** Flat tool definition for OpenAI Responses API (`/v1/responses`). */
export interface OpenAiResponsesToolDefinition {
  type: "function";
  name: string;
  description: string;
  parameters: Record<string, unknown>;
  strict?: boolean;
}

export interface OpenAiChatToolCall {
  id: string;
  type?: "function";
  function?: {
    name: string;
    arguments: string | Record<string, unknown>;
  };
  name?: string;
  arguments?: string | Record<string, unknown>;
}

export interface OpenAiToolMessage {
  role: "tool";
  tool_call_id: string;
  content: string;
}

export interface OpenAiResponseToolCall {
  call_id?: string;
  id?: string;
  name: string;
  arguments: string | Record<string, unknown>;
}

export interface OpenAiResponseToolOutput {
  type: "function_call_output";
  call_id: string;
  output: string;
}

export interface OpenAiAgentsMcpConfig {
  name: string;
  url: string;
  requestInit: {
    headers: Record<string, string>;
  };
}

export interface AnthropicToolDefinition {
  name: string;
  description: string;
  input_schema: Record<string, unknown>;
  defer_loading?: boolean;
}

export interface AnthropicToolUseBlock {
  type?: string;
  id: string;
  name: string;
  input?: Record<string, unknown>;
}

export interface AnthropicToolResultBlock {
  type: "tool_result";
  tool_use_id: string;
  content: string;
  is_error?: boolean;
}

export interface AnthropicMessageLike {
  content?: Array<{
    type: string;
    id?: string;
    name?: string;
    input?: Record<string, unknown>;
  }>;
}

export interface GeminiFunctionDeclaration {
  name: string;
  description: string;
  parameters: Record<string, unknown>;
}

export interface GeminiFunctionCall {
  name?: string;
  args?: Record<string, unknown>;
  id?: string;
  functionCall?: {
    name: string;
    args?: Record<string, unknown>;
    id?: string;
  };
}

export interface GeminiFunctionResponsePart {
  functionResponse: {
    name: string;
    response: Record<string, unknown>;
    id?: string;
  };
}

export interface LangChainToolDescriptor {
  name: string;
  description: string;
  schema: Record<string, unknown>;
  func: (args: Record<string, unknown>) => Promise<string>;
}

export type LangChainToolFactory<TTool = unknown> = (
  func: (args: Record<string, unknown>) => Promise<string>,
  fields: {
    name: string;
    description: string;
    schema: Record<string, unknown>;
  },
) => TTool;

export interface OAuthProtectedResourceMetadata {
  resource: string;
  authorization_servers: string[];
  bearer_methods_supported?: string[];
  dpop_signing_alg_values_supported?: string[];
  scopes_supported?: string[];
  [key: string]: unknown;
}

export interface OAuthAuthorizationServerMetadata {
  issuer: string;
  authorization_endpoint: string;
  token_endpoint: string;
  registration_endpoint?: string;
  scopes_supported?: string[];
  code_challenge_methods_supported?: string[];
  token_endpoint_auth_methods_supported?: string[];
  authorization_response_iss_parameter_supported?: boolean;
  client_id_metadata_document_supported?: boolean;
  dpop_signing_alg_values_supported?: string[];
  [key: string]: unknown;
}

export interface DiscoveredAuthMetadata {
  resource: string;
  issuer: string;
  authorizationEndpoint: string;
  tokenEndpoint: string;
  registrationEndpoint?: string;
  scopesSupported: string[];
  codeChallengeMethodsSupported: string[];
  resourceMetadata: OAuthProtectedResourceMetadata;
  authorizationServerMetadata: OAuthAuthorizationServerMetadata;
}

export interface PkcePair {
  codeVerifier: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
}

export interface AuthorizationRequestInput {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  scopes?: string[];
  resource?: string;
  expectedIssuer?: string;
  state?: string;
  codeChallenge?: string;
  extraParams?: Record<string, string>;
}

export interface AuthorizationRequestOutput {
  url: string;
  state: string;
  codeVerifier: string;
  codeChallenge: string;
  expectedIssuer?: string;
}

export interface ValidateAuthorizationCallbackInput {
  expectedState: string;
  returnedState: string | null | undefined;
  expectedIssuer?: string | null;
  returnedIss?: string | null;
  requireIss?: boolean;
}

export interface TokenExchangeInput {
  tokenEndpoint: string;
  code: string;
  redirectUri: string;
  codeVerifier: string;
  clientId: string;
  clientSecret?: string;
  tokenEndpointAuthMethod?: "none" | "client_secret_post" | "client_secret_basic";
  resource?: string;
  dpopProof?: string;
  /**
   * RFC 9449 §8 dynamic DPoP proof generator for the token endpoint. Automatically retried once
   * with the server-supplied `nonce` when the authorization server responds with HTTP 400
   * `error: "use_dpop_nonce"` and a `DPoP-Nonce` header.
   */
  dpopProofProvider?: (input: {
    method: string;
    url: string;
    nonce?: string | null;
  }) => Promise<string> | string;
  /** Optional pre-cached `DPoP-Nonce` value passed into `dpopProofProvider` on the initial attempt. */
  dpopNonce?: string;
  fetch?: typeof globalThis.fetch;
  signal?: AbortSignal;
}

export interface TokenRefreshInput {
  tokenEndpoint: string;
  refreshToken: string;
  clientId: string;
  clientSecret?: string;
  tokenEndpointAuthMethod?: "none" | "client_secret_post" | "client_secret_basic";
  scope?: string;
  resource?: string;
  dpopProof?: string;
  /**
   * RFC 9449 §8 dynamic DPoP proof generator for the token endpoint. Automatically retried once
   * with the server-supplied `nonce` when the authorization server responds with HTTP 400
   * `error: "use_dpop_nonce"` and a `DPoP-Nonce` header.
   */
  dpopProofProvider?: (input: {
    method: string;
    url: string;
    nonce?: string | null;
  }) => Promise<string> | string;
  /** Optional pre-cached `DPoP-Nonce` value passed into `dpopProofProvider` on the initial attempt. */
  dpopNonce?: string;
  fetch?: typeof globalThis.fetch;
  signal?: AbortSignal;
}

export interface OAuthTokenResponse {
  accessToken: string;
  refreshToken?: string;
  tokenType: string;
  expiresIn?: number;
  scope?: string;
  raw: Record<string, unknown>;
}

export interface VerifyWebhookOptions {
  rawBody: string | Uint8Array;
  timestamp: string;
  nonce: string;
  signature: string;
  signingSecret: string;
  toleranceSec?: number;
  seenNonces?: Set<string>;
  nowMs?: number;
}
