import type { McpToolCallResult } from "./types.js";

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function parseRetryAfterSeconds(raw: string | null): number | null {
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed) return null;
  if (/^\d+$/.test(trimmed)) {
    const parsed = Number.parseInt(trimmed, 10);
    return Number.isFinite(parsed) && parsed >= 0 ? parsed : null;
  }
  const timestamp = Date.parse(trimmed);
  if (Number.isFinite(timestamp)) {
    return Math.max(0, Math.ceil((timestamp - Date.now()) / 1000));
  }
  return null;
}

function parseOptionalInt(raw: string | null): number | null {
  if (!raw) return null;
  const parsed = Number.parseInt(raw.trim(), 10);
  return Number.isFinite(parsed) ? parsed : null;
}

function optionalString(value: unknown): string | null {
  return typeof value === "string" && value.trim().length > 0 ? value.trim() : null;
}

export interface SmartMcpErrorOptions {
  status: number;
  code?: number | string;
  requestId?: string | null;
  data?: unknown;
  details?: unknown;
  retryable?: boolean;
}

export class SmartMcpError extends Error {
  readonly status: number;
  readonly code?: number | string;
  readonly requestId: string | null;
  readonly data?: unknown;
  readonly details?: unknown;
  readonly retryable: boolean;

  constructor(message: string, options: SmartMcpErrorOptions) {
    super(message);
    this.name = "SmartMcpError";
    Object.setPrototypeOf(this, new.target.prototype);
    this.status = options.status;
    this.code = options.code;
    this.requestId = options.requestId ?? null;
    const resolvedData = options.data !== undefined ? options.data : options.details;
    this.data = resolvedData;
    this.details = resolvedData;
    this.retryable = Boolean(options.retryable);
  }
}

export class SmartMcpRateLimitError extends SmartMcpError {
  readonly retryAfterSec: number | null;
  readonly limit: number | null;
  readonly remaining: number | null;
  readonly reset: string | null;

  constructor(
    message: string,
    options: {
      status?: number;
      code?: number | string;
      requestId?: string | null;
      retryAfterSec?: number | null;
      limit?: number | null;
      remaining?: number | null;
      reset?: string | null;
      data?: unknown;
      details?: unknown;
    } = {},
  ) {
    super(message, {
      status: options.status ?? 429,
      code: options.code ?? -32048,
      requestId: options.requestId,
      data: options.data ?? options.details,
      retryable: true,
    });
    this.name = "SmartMcpRateLimitError";
    this.retryAfterSec = options.retryAfterSec ?? null;
    this.limit = options.limit ?? null;
    this.remaining = options.remaining ?? null;
    this.reset = options.reset ?? null;
  }
}

export class SmartMcpApprovalRequiredError extends SmartMcpError {
  readonly approvalId: string | null;
  readonly approvalUrl: string | null;
  readonly elicitation: Record<string, unknown> | null;
  readonly requestState: string | null;
  readonly toolName: string | null;

  constructor(
    message: string,
    options: {
      status?: number;
      code?: number | string;
      requestId?: string | null;
      approvalId?: string | null;
      approvalUrl?: string | null;
      elicitation?: Record<string, unknown> | null;
      requestState?: string | null;
      toolName?: string | null;
      data?: unknown;
    } = {},
  ) {
    super(message, {
      status: options.status ?? 409,
      code: options.code ?? "approval_required",
      requestId: options.requestId,
      data: options.data,
      retryable: false,
    });
    this.name = "SmartMcpApprovalRequiredError";
    this.approvalId = options.approvalId ?? null;
    this.approvalUrl = options.approvalUrl ?? null;
    this.elicitation = options.elicitation ?? null;
    this.requestState = options.requestState ?? null;
    this.toolName = options.toolName ?? null;
  }

  static fromChallenge(
    challenge: McpToolCallResult,
    message?: string,
  ): SmartMcpApprovalRequiredError {
    const elicitation = isRecord(challenge.elicitation) ? challenge.elicitation : null;
    const textMsg =
      message ??
      (typeof challenge.content?.[0]?.text === "string" && challenge.content[0].text.trim()
        ? challenge.content[0].text
        : "MRTR human approval required before tool execution.");
    return new SmartMcpApprovalRequiredError(textMsg, {
      status: 202,
      code: "approval_required",
      approvalId: optionalString(challenge.approvalId) ?? optionalString(challenge.taskId),
      approvalUrl: optionalString(challenge.approvalUrl),
      elicitation,
      requestState: optionalString(challenge.requestState),
      toolName: optionalString(challenge.tool),
      data: challenge,
    });
  }
}

export class SmartMcpAuthRequiredError extends SmartMcpError {
  readonly authorizationUrl: string | null;
  readonly connectUrl: string | null;
  readonly elicitation: Record<string, unknown> | null;
  readonly serverId: string | null;
  readonly wwwAuthenticate: string | null;
  readonly dpopNonce: string | null;

  constructor(
    message: string,
    options: {
      status?: number;
      code?: number | string;
      requestId?: string | null;
      authorizationUrl?: string | null;
      connectUrl?: string | null;
      elicitation?: Record<string, unknown> | null;
      serverId?: string | null;
      wwwAuthenticate?: string | null;
      dpopNonce?: string | null;
      data?: unknown;
    } = {},
  ) {
    super(message, {
      status: options.status ?? 401,
      code: options.code ?? -32001,
      requestId: options.requestId,
      data: options.data,
      retryable: false,
    });
    this.name = "SmartMcpAuthRequiredError";
    this.authorizationUrl = options.authorizationUrl ?? null;
    this.connectUrl = options.connectUrl ?? null;
    this.elicitation = options.elicitation ?? null;
    this.serverId = options.serverId ?? null;
    this.wwwAuthenticate = options.wwwAuthenticate ?? null;
    this.dpopNonce = options.dpopNonce ?? null;
  }
}

export class SmartMcpPolicyDeniedError extends SmartMcpError {
  readonly toolName: string | null;
  readonly requiredScope: string | null;

  constructor(
    message: string,
    options: {
      status?: number;
      code?: number | string;
      requestId?: string | null;
      toolName?: string | null;
      requiredScope?: string | null;
      data?: unknown;
    } = {},
  ) {
    super(message, {
      status: options.status ?? 403,
      code: options.code ?? -32041,
      requestId: options.requestId,
      data: options.data,
      retryable: false,
    });
    this.name = "SmartMcpPolicyDeniedError";
    this.toolName = options.toolName ?? null;
    this.requiredScope = options.requiredScope ?? null;
  }
}

export class SmartMcpToolQuarantinedError extends SmartMcpError {
  readonly toolName: string | null;
  readonly trustStatus: string | null;

  constructor(
    message: string,
    options: {
      status?: number;
      code?: number | string;
      requestId?: string | null;
      toolName?: string | null;
      trustStatus?: string | null;
      data?: unknown;
    } = {},
  ) {
    super(message, {
      status: options.status ?? 409,
      code: options.code ?? -32040,
      requestId: options.requestId,
      data: options.data,
      retryable: false,
    });
    this.name = "SmartMcpToolQuarantinedError";
    this.toolName = options.toolName ?? null;
    this.trustStatus = options.trustStatus ?? null;
  }
}

export function throwSmartMcpResponseError(
  response: Response,
  payload: unknown,
  fallbackMessage: string,
): never {
  const record = isRecord(payload) ? payload : null;
  const rpcErr = record && isRecord(record.error) ? record.error : null;
  const message =
    (typeof rpcErr?.message === "string" && rpcErr.message) ||
    (typeof record?.message === "string" && record.message) ||
    (typeof record?.detail === "string" && record.detail) ||
    (typeof record?.title === "string" && record.title) ||
    (typeof record?.error === "string" && record.error) ||
    `${fallbackMessage} (HTTP ${response.status})`;
  const code =
    typeof rpcErr?.code === "number" || typeof rpcErr?.code === "string"
      ? rpcErr.code
      : typeof record?.code === "number" || typeof record?.code === "string"
        ? record.code
        : typeof record?.error === "string"
          ? record.error
          : undefined;
  const requestId =
    optionalString(response.headers.get("x-request-id")) ??
    optionalString(record?.requestId) ??
    null;
  const data = rpcErr?.data ?? record?.data ?? payload;
  const dataRecord = isRecord(data) ? data : null;
  const codeKey = optionalString(dataRecord?.codeKey);

  if (
    response.status === 429 ||
    code === -32048 ||
    code === -32043 ||
    code === "rate_limit_exceeded" ||
    code === "PLAN_QUOTA_EXCEEDED" ||
    codeKey === "SANDBOX_QUOTA_EXCEEDED" ||
    codeKey === "RATE_LIMIT_EXCEEDED" ||
    codeKey === "UPSTREAM_RATE_LIMITED"
  ) {
    const dataRetrySec =
      dataRecord && typeof dataRecord.retryAfterSec === "number" ? dataRecord.retryAfterSec : null;
    const retryAfterSec =
      parseRetryAfterSeconds(response.headers.get("retry-after")) ?? dataRetrySec;
    throw new SmartMcpRateLimitError(message, {
      status: response.status,
      code: code ?? -32048,
      requestId,
      retryAfterSec,
      limit: parseOptionalInt(response.headers.get("x-ratelimit-limit")),
      remaining: parseOptionalInt(response.headers.get("x-ratelimit-remaining")),
      reset: response.headers.get("x-ratelimit-reset"),
      data,
    });
  }

  if (
    code === -32040 ||
    code === "tool_quarantined" ||
    codeKey === "TOOL_QUARANTINED" ||
    codeKey === "TOOL_BLOCKED"
  ) {
    throw new SmartMcpToolQuarantinedError(message, {
      status: response.status,
      code: code ?? -32040,
      requestId,
      toolName: optionalString(dataRecord?.tool) ?? optionalString(record?.tool),
      trustStatus: optionalString(dataRecord?.trustStatus),
      data,
    });
  }

  const elicitation =
    dataRecord && isRecord(dataRecord.elicitation) ? dataRecord.elicitation : null;

  const hasApprovalPayload =
    dataRecord !== null &&
    (dataRecord.mrtrStatus === "input_required" ||
      dataRecord.approvalRequired === true ||
      (typeof dataRecord.approvalId === "string" &&
        (dataRecord.status === "pending" ||
          typeof dataRecord.approvalUrl === "string" ||
          elicitation !== null)));

  if (code === "approval_required" || codeKey === "APPROVAL_REQUIRED" || hasApprovalPayload) {
    throw new SmartMcpApprovalRequiredError(message, {
      status: response.status,
      code: code ?? "approval_required",
      requestId,
      approvalId: optionalString(dataRecord?.approvalId) ?? optionalString(dataRecord?.taskId),
      approvalUrl: optionalString(dataRecord?.approvalUrl) ?? optionalString(elicitation?.url),
      elicitation,
      requestState: optionalString(dataRecord?.requestState),
      toolName: optionalString(dataRecord?.tool) ?? optionalString(record?.tool),
      data,
    });
  }

  if (
    code === -32001 ||
    response.status === 401 ||
    code === "unauthorized" ||
    code === "auth_required" ||
    codeKey === "UPSTREAM_AUTH_REQUIRED" ||
    codeKey === "USER_GRANT_FORBIDDEN"
  ) {
    const connectUrl = optionalString(dataRecord?.connectUrl) ?? optionalString(elicitation?.url);
    const authorizationUrl = optionalString(dataRecord?.authorizationUrl) ?? connectUrl;
    throw new SmartMcpAuthRequiredError(message, {
      status: response.status,
      code: code ?? -32001,
      requestId,
      authorizationUrl,
      connectUrl,
      elicitation,
      serverId: optionalString(dataRecord?.serverId),
      wwwAuthenticate:
        optionalString(response.headers.get("www-authenticate")) ??
        optionalString(dataRecord?.wwwAuthenticate),
      dpopNonce: optionalString(response.headers.get("dpop-nonce")),
      data,
    });
  }

  if (
    code === -32041 ||
    code === -32042 ||
    code === -32045 ||
    code === -32046 ||
    code === -32047 ||
    code === "insufficient_scope" ||
    code === "forbidden" ||
    code === "ERR_SCOPE_FORBIDDEN" ||
    codeKey === "POLICY_DENIED_CEL" ||
    codeKey === "INSUFFICIENT_SCOPE" ||
    codeKey === "EGRESS_BLOCKED_SSRF" ||
    codeKey === "PROMPT_INJECTION_BLOCKED" ||
    codeKey === "MEMORY_CLEARANCE_DENIED" ||
    codeKey === "MEMORY_DISABLED" ||
    response.status === 403
  ) {
    throw new SmartMcpPolicyDeniedError(message, {
      status: response.status,
      code: code ?? -32041,
      requestId,
      toolName: optionalString(dataRecord?.tool) ?? optionalString(record?.tool),
      requiredScope: optionalString(dataRecord?.requiredScope),
      data,
    });
  }

  throw new SmartMcpError(message, {
    status: response.status,
    code,
    requestId,
    retryable:
      response.status >= 500 ||
      response.status === 408 ||
      code === -32044 ||
      code === -32049 ||
      code === -32050 ||
      codeKey === "RESOURCE_BUSY",
    data,
  });
}
