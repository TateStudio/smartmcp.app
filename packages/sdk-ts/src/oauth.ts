import { SmartMcpError, throwSmartMcpResponseError } from "./errors.js";
import type {
  AuthorizationRequestInput,
  AuthorizationRequestOutput,
  DiscoveredAuthMetadata,
  OAuthAuthorizationServerMetadata,
  OAuthProtectedResourceMetadata,
  OAuthTokenResponse,
  PkcePair,
  TokenExchangeInput,
  TokenRefreshInput,
  ValidateAuthorizationCallbackInput,
} from "./types.js";

function toBase64Url(bytes: Uint8Array): string {
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function toBase64Utf8(value: string): string {
  const bytes = new TextEncoder().encode(value);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i] ?? 0);
  }
  return btoa(binary);
}

function normalizeOriginUrl(raw: string): URL {
  const parsed = new URL(raw.trim());
  if (parsed.protocol !== "https:" && parsed.protocol !== "http:") {
    throw new Error("SmartMCP OAuth URL must use https:// (or http:// for local development).");
  }
  if (parsed.username || parsed.password) {
    throw new Error("SmartMCP OAuth URL must not contain embedded credentials.");
  }
  return parsed;
}

function timingSafeEqualUtf8(a: string, b: string): boolean {
  const aBytes = new TextEncoder().encode(a);
  const bBytes = new TextEncoder().encode(b);
  const maxLen = Math.max(aBytes.length, bBytes.length);
  let diff = aBytes.length ^ bBytes.length;
  for (let i = 0; i < maxLen; i += 1) {
    diff |= (aBytes[i] ?? 0) ^ (bBytes[i] ?? 0);
  }
  return diff === 0;
}

function buildTokenResponse(raw: Record<string, unknown>): OAuthTokenResponse {
  const accessToken = typeof raw.access_token === "string" ? raw.access_token.trim() : "";
  if (!accessToken) {
    throw new SmartMcpError("OAuth token response missing access_token", {
      status: 502,
      code: "invalid_token_response",
      data: raw,
    });
  }
  return {
    accessToken,
    ...(typeof raw.refresh_token === "string" && raw.refresh_token.trim()
      ? { refreshToken: raw.refresh_token.trim() }
      : {}),
    tokenType:
      typeof raw.token_type === "string" && raw.token_type.trim()
        ? raw.token_type.trim()
        : "Bearer",
    ...(typeof raw.expires_in === "number" && Number.isFinite(raw.expires_in)
      ? { expiresIn: Math.floor(raw.expires_in) }
      : {}),
    ...(typeof raw.scope === "string" && raw.scope.trim() ? { scope: raw.scope.trim() } : {}),
    raw,
  };
}

function getWebCrypto(): Crypto {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new Error("WebCrypto API (crypto.subtle) is required for PKCE S256.");
  }
  return globalThis.crypto;
}

/**
 * Generates an RFC 7636 PKCE `code_verifier` and `S256` `code_challenge` using WebCrypto.
 */
export async function generatePkcePair(): Promise<PkcePair> {
  const webCrypto = getWebCrypto();
  const verifierBytes = new Uint8Array(32);
  webCrypto.getRandomValues(verifierBytes);
  const codeVerifier = toBase64Url(verifierBytes);
  const digest = await webCrypto.subtle.digest("SHA-256", new TextEncoder().encode(codeVerifier));
  const codeChallenge = toBase64Url(new Uint8Array(digest));
  return {
    codeVerifier,
    codeChallenge,
    codeChallengeMethod: "S256",
  };
}

/**
 * Discovers RFC 9728 Protected Resource Metadata (`/.well-known/oauth-protected-resource`)
 * and RFC 8414 Authorization Server Metadata (`/.well-known/oauth-authorization-server`).
 */
export async function discoverAuthMetadata(
  baseUrl: string,
  profileSlug?: string,
  options: { fetch?: typeof globalThis.fetch; signal?: AbortSignal } = {},
): Promise<DiscoveredAuthMetadata> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("A global or custom fetch implementation is required.");
  }
  const base = normalizeOriginUrl(baseUrl);
  const cleanOrigin = `${base.origin}${base.pathname.replace(/\/+$/, "")}`;
  const slug = profileSlug?.trim();
  const prmCandidates = slug
    ? [
        `/.well-known/oauth-protected-resource/mcp/${encodeURIComponent(slug)}`,
        "/.well-known/oauth-protected-resource",
      ]
    : ["/.well-known/oauth-protected-resource/mcp", "/.well-known/oauth-protected-resource"];

  let prmPayload: OAuthProtectedResourceMetadata | null = null;
  for (let idx = 0; idx < prmCandidates.length; idx += 1) {
    const prmUrl = `${cleanOrigin}${prmCandidates[idx]}`;
    const prmRes = await fetchImpl(prmUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: options.signal,
    });
    const prmText = await prmRes.text();
    const parsed = prmText.trim()
      ? (JSON.parse(prmText) as OAuthProtectedResourceMetadata)
      : ({} as OAuthProtectedResourceMetadata);
    if (prmRes.ok) {
      prmPayload = parsed;
      break;
    }
    if (prmRes.status === 404 && idx + 1 < prmCandidates.length) {
      continue;
    }
    throwSmartMcpResponseError(prmRes, parsed, `Failed fetching OAuth PRM from ${prmUrl}`);
  }
  const resolvedPrm = prmPayload ?? ({} as OAuthProtectedResourceMetadata);

  const rawAuthServer =
    Array.isArray(resolvedPrm.authorization_servers) && resolvedPrm.authorization_servers[0]
      ? String(resolvedPrm.authorization_servers[0])
      : cleanOrigin;
  const authServerUrl = normalizeOriginUrl(rawAuthServer);
  const asPath = authServerUrl.pathname.replace(/\/+$/, "");
  // RFC 8414 §3.1 inserts `/.well-known/oauth-authorization-server` before any issuer path
  // component; OpenID Connect Discovery 1.0 appends `/.well-known/openid-configuration`.
  const asCandidates = asPath
    ? [
        `${authServerUrl.origin}/.well-known/oauth-authorization-server${asPath}`,
        `${authServerUrl.origin}/.well-known/openid-configuration${asPath}`,
        `${authServerUrl.origin}${asPath}/.well-known/openid-configuration`,
      ]
    : [
        `${authServerUrl.origin}/.well-known/oauth-authorization-server`,
        `${authServerUrl.origin}/.well-known/openid-configuration`,
      ];

  let asPayload: OAuthAuthorizationServerMetadata | null = null;
  for (let idx = 0; idx < asCandidates.length; idx += 1) {
    const asMetaUrl = asCandidates[idx] ?? "";
    const asRes = await fetchImpl(asMetaUrl, {
      method: "GET",
      headers: { Accept: "application/json" },
      redirect: "error",
      signal: options.signal,
    });
    const asText = await asRes.text();
    const parsed = asText.trim()
      ? (JSON.parse(asText) as OAuthAuthorizationServerMetadata)
      : ({} as OAuthAuthorizationServerMetadata);
    if (asRes.ok) {
      asPayload = parsed;
      break;
    }
    if (asRes.status === 404 && idx + 1 < asCandidates.length) {
      continue;
    }
    throwSmartMcpResponseError(
      asRes,
      parsed,
      `Failed fetching OAuth authorization server metadata from ${asMetaUrl}`,
    );
  }
  const resolvedAs = asPayload ?? ({} as OAuthAuthorizationServerMetadata);
  const fallbackResource = slug
    ? `${cleanOrigin}/mcp/${encodeURIComponent(slug)}`
    : `${cleanOrigin}/mcp`;

  return {
    resource:
      typeof resolvedPrm.resource === "string" && resolvedPrm.resource
        ? resolvedPrm.resource
        : fallbackResource,
    issuer:
      typeof resolvedAs.issuer === "string" && resolvedAs.issuer
        ? resolvedAs.issuer
        : authServerUrl.origin,
    authorizationEndpoint: String(resolvedAs.authorization_endpoint ?? ""),
    tokenEndpoint: String(resolvedAs.token_endpoint ?? ""),
    ...(typeof resolvedAs.registration_endpoint === "string"
      ? { registrationEndpoint: resolvedAs.registration_endpoint }
      : {}),
    scopesSupported: Array.isArray(resolvedAs.scopes_supported)
      ? resolvedAs.scopes_supported.filter((s): s is string => typeof s === "string")
      : Array.isArray(resolvedPrm.scopes_supported)
        ? resolvedPrm.scopes_supported.filter((s): s is string => typeof s === "string")
        : [],
    codeChallengeMethodsSupported: Array.isArray(resolvedAs.code_challenge_methods_supported)
      ? resolvedAs.code_challenge_methods_supported.filter(
          (s): s is string => typeof s === "string",
        )
      : ["S256"],
    resourceMetadata: resolvedPrm,
    authorizationServerMetadata: resolvedAs,
  };
}

/**
 * Builds an OAuth 2.1 + PKCE (`S256`) authorization request URL with RFC 8707 `resource`.
 */
export async function createAuthorizationRequest(
  input: AuthorizationRequestInput,
): Promise<AuthorizationRequestOutput> {
  const endpoint = normalizeOriginUrl(input.authorizationEndpoint);
  const webCrypto = getWebCrypto();

  let codeVerifier = "";
  let codeChallenge = input.codeChallenge?.trim() ?? "";
  if (!codeChallenge) {
    const pair = await generatePkcePair();
    codeVerifier = pair.codeVerifier;
    codeChallenge = pair.codeChallenge;
  }

  let state = input.state?.trim() ?? "";
  if (!state) {
    const stateBytes = new Uint8Array(24);
    webCrypto.getRandomValues(stateBytes);
    state = toBase64Url(stateBytes);
  }

  endpoint.searchParams.set("response_type", "code");
  endpoint.searchParams.set("client_id", input.clientId.trim());
  endpoint.searchParams.set("redirect_uri", input.redirectUri.trim());
  endpoint.searchParams.set("code_challenge", codeChallenge);
  endpoint.searchParams.set("code_challenge_method", "S256");
  endpoint.searchParams.set("state", state);
  if (input.scopes && input.scopes.length > 0) {
    endpoint.searchParams.set("scope", input.scopes.join(" "));
  }
  if (input.resource?.trim()) {
    endpoint.searchParams.set("resource", input.resource.trim());
  }
  if (input.extraParams) {
    for (const [k, v] of Object.entries(input.extraParams)) {
      endpoint.searchParams.set(k, v);
    }
  }

  return {
    url: endpoint.toString(),
    state,
    codeVerifier,
    codeChallenge,
    ...(input.expectedIssuer?.trim() ? { expectedIssuer: input.expectedIssuer.trim() } : {}),
  };
}

/**
 * Validates OAuth 2.1 callback CSRF `state` (constant-time comparison) and RFC 9207 §2.4 `iss`
 * issuer identifier via exact string comparison against expected authorization request values.
 */
export function validateAuthorizationCallback(input: ValidateAuthorizationCallbackInput): void {
  const expectedState = input.expectedState.trim();
  const returnedState = typeof input.returnedState === "string" ? input.returnedState.trim() : "";
  if (!expectedState || !returnedState || !timingSafeEqualUtf8(returnedState, expectedState)) {
    throw new Error("OAuth callback state mismatch (CSRF validation failed).");
  }

  const expectedIssuer = typeof input.expectedIssuer === "string" ? input.expectedIssuer : "";
  if (expectedIssuer.length > 0) {
    const returnedIss = typeof input.returnedIss === "string" ? input.returnedIss : "";
    if (returnedIss.length > 0) {
      if (returnedIss !== expectedIssuer) {
        throw new Error("OAuth callback iss parameter does not match expected issuer.");
      }
    } else if (input.requireIss) {
      throw new Error("OAuth callback missing required RFC 9207 iss parameter.");
    }
  }
}

async function postTokenForm(
  tokenEndpoint: string,
  form: URLSearchParams,
  options: {
    clientId: string;
    clientSecret?: string;
    tokenEndpointAuthMethod?: "none" | "client_secret_post" | "client_secret_basic";
    dpopProof?: string;
    dpopProofProvider?: (input: {
      method: string;
      url: string;
      nonce?: string | null;
    }) => Promise<string> | string;
    dpopNonce?: string;
    fetch?: typeof globalThis.fetch;
    signal?: AbortSignal;
  },
): Promise<OAuthTokenResponse> {
  const fetchImpl = options.fetch ?? globalThis.fetch;
  if (typeof fetchImpl !== "function") {
    throw new Error("A global or custom fetch implementation is required.");
  }
  const url = normalizeOriginUrl(tokenEndpoint).toString();
  const baseHeaders: Record<string, string> = {
    "Content-Type": "application/x-www-form-urlencoded",
    Accept: "application/json",
  };
  if (options.clientSecret && options.tokenEndpointAuthMethod === "client_secret_basic") {
    baseHeaders.Authorization = `Basic ${toBase64Utf8(`${options.clientId}:${options.clientSecret}`)}`;
  } else {
    form.set("client_id", options.clientId);
    if (options.clientSecret) {
      form.set("client_secret", options.clientSecret);
    }
  }

  let currentNonce = options.dpopNonce?.trim() || null;
  let nonceRetried = false;

  while (true) {
    const headers: Record<string, string> = { ...baseHeaders };
    if (options.dpopProofProvider) {
      const proof = (
        await options.dpopProofProvider({
          method: "POST",
          url,
          nonce: currentNonce,
        })
      ).trim();
      if (proof.length > 0) {
        headers.DPoP = proof;
      }
    } else if (options.dpopProof?.trim()) {
      headers.DPoP = options.dpopProof.trim();
    }

    const response = await fetchImpl(url, {
      method: "POST",
      headers,
      body: form.toString(),
      redirect: "error",
      signal: options.signal,
    });
    const text = await response.text();
    let parsed: Record<string, unknown> = {};
    if (text.trim()) {
      try {
        parsed = JSON.parse(text) as Record<string, unknown>;
      } catch {
        parsed = { message: text };
      }
    }

    // RFC 9449 §8: Authorization Server DPoP-Nonce challenge (HTTP 400 + error: "use_dpop_nonce")
    const responseNonce = response.headers.get("dpop-nonce")?.trim() || null;
    if (
      response.status === 400 &&
      responseNonce &&
      parsed.error === "use_dpop_nonce" &&
      !nonceRetried &&
      options.dpopProofProvider
    ) {
      currentNonce = responseNonce;
      nonceRetried = true;
      continue;
    }

    if (!response.ok) {
      throwSmartMcpResponseError(response, parsed, `OAuth token request to ${url} failed`);
    }
    return buildTokenResponse(parsed);
  }
}

/**
 * Exchanges an OAuth 2.1 authorization code + PKCE `code_verifier` at `tokenEndpoint`.
 */
export async function exchangeAuthorizationCode(
  input: TokenExchangeInput,
): Promise<OAuthTokenResponse> {
  const form = new URLSearchParams({
    grant_type: "authorization_code",
    code: input.code,
    redirect_uri: input.redirectUri,
    code_verifier: input.codeVerifier,
  });
  if (input.resource?.trim()) {
    form.set("resource", input.resource.trim());
  }
  return postTokenForm(input.tokenEndpoint, form, input);
}

/**
 * Refreshes an OAuth 2.1 access token (supporting optional narrow `scope` forwarding).
 */
export async function refreshAccessToken(input: TokenRefreshInput): Promise<OAuthTokenResponse> {
  const form = new URLSearchParams({
    grant_type: "refresh_token",
    refresh_token: input.refreshToken,
  });
  if (input.scope?.trim()) {
    form.set("scope", input.scope.trim());
  }
  if (input.resource?.trim()) {
    form.set("resource", input.resource.trim());
  }
  return postTokenForm(input.tokenEndpoint, form, input);
}

export const SmartMcpOAuth = {
  discoverAuthMetadata,
  generatePkcePair,
  createAuthorizationRequest,
  validateAuthorizationCallback,
  exchangeAuthorizationCode,
  refreshAccessToken,
} as const;
