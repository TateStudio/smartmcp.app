import type { VerifyWebhookOptions } from "./types.js";

const DEFAULT_TOLERANCE_SEC = 300;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/i;

function getSubtleCrypto(): SubtleCrypto {
  if (typeof globalThis.crypto === "undefined" || !globalThis.crypto.subtle) {
    throw new Error("WebCrypto API (crypto.subtle) is required for webhook verification.");
  }
  return globalThis.crypto.subtle;
}

function parseTimestampMs(raw: string): number {
  const trimmed = raw.trim();
  if (!trimmed) return Number.NaN;
  if (/^\d+(?:\.\d+)?$/.test(trimmed)) {
    const num = Number(trimmed);
    if (!Number.isFinite(num)) return Number.NaN;
    return num < 1e12 ? num * 1000 : num;
  }
  return Date.parse(trimmed);
}

function hexToBytes(hex: string): Uint8Array | null {
  if (!HEX_SHA256_RE.test(hex)) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    const byte = Number.parseInt(hex.slice(i * 2, i * 2 + 2), 16);
    if (!Number.isFinite(byte)) return null;
    out[i] = byte;
  }
  return out;
}

function bytesToHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i += 1) {
    out += (bytes[i] ?? 0).toString(16).padStart(2, "0");
  }
  return out;
}

function buildSignedPayloadBytes(
  timestamp: string,
  nonce: string,
  rawBody: string | Uint8Array,
): Uint8Array {
  const encoder = new TextEncoder();
  const prefix = encoder.encode(`${timestamp}.${nonce}.`);
  const bodyBytes = typeof rawBody === "string" ? encoder.encode(rawBody) : rawBody;
  const combined = new Uint8Array(prefix.length + bodyBytes.length);
  combined.set(prefix, 0);
  combined.set(bodyBytes, prefix.length);
  return combined;
}

/**
 * Computes a SmartMCP `v1=<hex>` HMAC-SHA256 signature over `${timestamp}.${nonce}.${rawBody}`
 * using standard WebCrypto (portable across Node, Edge workers, Deno, and browsers).
 */
export async function computeSmartMcpWebhookSignature(params: {
  rawBody: string | Uint8Array;
  timestamp: string;
  nonce: string;
  signingSecret: string;
}): Promise<string> {
  const subtle = getSubtleCrypto();
  const secretBytes = new TextEncoder().encode(params.signingSecret);
  const key = await subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-256" }, false, [
    "sign",
  ]);
  const payload = buildSignedPayloadBytes(params.timestamp, params.nonce, params.rawBody);
  const mac = await subtle.sign("HMAC", key, payload as BufferSource);
  return `v1=${bytesToHex(new Uint8Array(mac))}`;
}

/**
 * Verifies an incoming SmartMCP webhook signature (`X-SmartMCP-Signature-256: v1=<hex>`)
 * over `${timestamp}.${nonce}.${rawBody}` in constant time with timestamp window and nonce
 * replay protection.
 */
export async function verifySmartMcpWebhook(options: VerifyWebhookOptions): Promise<boolean> {
  const { rawBody, timestamp, nonce, signature, signingSecret } = options;
  if (
    !signingSecret ||
    !timestamp.trim() ||
    !nonce.trim() ||
    typeof signature !== "string" ||
    !signature.startsWith("v1=")
  ) {
    return false;
  }

  const tsMs = parseTimestampMs(timestamp);
  if (!Number.isFinite(tsMs)) {
    return false;
  }
  const toleranceSec = options.toleranceSec ?? DEFAULT_TOLERANCE_SEC;
  if (toleranceSec >= 0) {
    const nowMs = options.nowMs ?? Date.now();
    if (Math.abs(nowMs - tsMs) > toleranceSec * 1000) {
      return false;
    }
  }

  if (options.seenNonces?.has(nonce)) {
    return false;
  }

  const sigBytes = hexToBytes(signature.slice(3));
  if (!sigBytes) {
    return false;
  }

  const subtle = getSubtleCrypto();
  const secretBytes = new TextEncoder().encode(signingSecret);
  const key = await subtle.importKey("raw", secretBytes, { name: "HMAC", hash: "SHA-256" }, false, [
    "verify",
  ]);
  const payload = buildSignedPayloadBytes(timestamp, nonce, rawBody);
  const valid = await subtle.verify("HMAC", key, sigBytes as BufferSource, payload as BufferSource);
  if (!valid) {
    return false;
  }

  options.seenNonces?.add(nonce);
  return true;
}

function readHeader(
  headers: Headers | Record<string, string | string[] | undefined>,
  name: string,
): string {
  if (typeof Headers !== "undefined" && headers instanceof Headers) {
    return headers.get(name) ?? "";
  }
  const target = name.toLowerCase();
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target) {
      if (Array.isArray(v)) return v[0] ?? "";
      return typeof v === "string" ? v : "";
    }
  }
  return "";
}

/**
 * Convenience helper that extracts `X-SmartMCP-Timestamp`, `X-SmartMCP-Nonce`, and
 * `X-SmartMCP-Signature-256` from Web `Headers` or Node HTTP header objects and verifies them.
 */
export async function verifySmartMcpWebhookHeaders(params: {
  headers: Headers | Record<string, string | string[] | undefined>;
  rawBody: string | Uint8Array;
  signingSecret: string;
  toleranceSec?: number;
  seenNonces?: Set<string>;
  nowMs?: number;
}): Promise<boolean> {
  const timestamp = readHeader(params.headers, "x-smartmcp-timestamp");
  const nonce = readHeader(params.headers, "x-smartmcp-nonce");
  const signature = readHeader(params.headers, "x-smartmcp-signature-256");
  return verifySmartMcpWebhook({
    rawBody: params.rawBody,
    timestamp,
    nonce,
    signature,
    signingSecret: params.signingSecret,
    toleranceSec: params.toleranceSec,
    seenNonces: params.seenNonces,
    nowMs: params.nowMs,
  });
}
