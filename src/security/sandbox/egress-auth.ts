import { createHmac, randomUUID, timingSafeEqual } from "node:crypto";
import { isIP } from "node:net";
import { isDisallowedIp } from "../tools/targets.js";

/**
 * Per-execution egress authorization ("egress grant").
 *
 * The trusted application (the Docker sandbox provider) mints a short-lived,
 * HMAC-SHA256 authenticated grant bound to one execution, one host/port and a
 * fixed list of pinned IP addresses. The egress proxy verifies it before it
 * opens any outbound connection.
 *
 * The grant is a capability, not an identity token: it cannot be widened by
 * the holder. The worker may present it (it has to, to use the proxy), but it
 * cannot forge a different destination without the HMAC key.
 *
 * Format: `v1.<base64url(payload)>.<base64url(hmac)>`.
 */

export const EGRESS_GRANT_VERSION = 1;
export const EGRESS_GRANT_PREFIX = "v1";
export const EGRESS_GRANT_MIN_SECRET_BYTES = 32;
export const EGRESS_GRANT_MAX_TTL_SEC = 60;
export const EGRESS_GRANT_DEFAULT_MAX_TTL_SEC = 60;
export const EGRESS_GRANT_CLOCK_SKEW_SEC = 5;
export const EGRESS_GRANT_MAX_ADDRESSES = 16;
export const EGRESS_GRANT_MAX_HOST_CHARS = 253;

export interface EgressGrantPayload {
  v: 1;
  /** Unique grant id; the proxy rejects a second use. */
  jti: string;
  /** One execution; minted by trusted code from a random UUID. */
  executionId: string;
  /** Issued-at, epoch seconds. */
  iat: number;
  /** Expiry, epoch seconds. */
  exp: number;
  /** Approved destination hostname or IP literal, lowercase, no brackets. */
  host: string;
  port: number;
  /** Pinned addresses; the proxy connects only to these, never DNS. */
  addresses: string[];
  allowPrivate: boolean;
  scheme: "http" | "https";
}

export interface MintedEgressGrant {
  token: string;
  payload: EgressGrantPayload;
}

export interface MintEgressGrantInput {
  executionId: string;
  host: string;
  port: number;
  addresses: readonly string[];
  allowPrivate: boolean;
  scheme: "http" | "https";
  ttlMs: number;
}

export interface VerifyEgressGrantOptions {
  now?: () => number;
  /** CONNECT authority host the proxy is asked to reach. */
  expectedHost?: string;
  expectedPort?: number;
  maxTtlSec?: number;
  clockSkewSec?: number;
}

export type EgressGrantVerification =
  | { valid: true; payload: EgressGrantPayload }
  | { valid: false; reason: string };

/** Configuration error: the shared secret is too weak or malformed input. */
export class EgressGrantError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "EgressGrantError";
  }
}

function assertSecret(secret: string): void {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < EGRESS_GRANT_MIN_SECRET_BYTES) {
    throw new EgressGrantError(
      `egress authorization secret must be at least ${EGRESS_GRANT_MIN_SECRET_BYTES} bytes`,
    );
  }
}

/** Canonical comparison form: lowercase and no IPv6 brackets. */
export function normalizeEgressHost(value: string): string {
  const lower = value.trim().toLowerCase();
  return lower.startsWith("[") && lower.endsWith("]") ? lower.slice(1, -1) : lower;
}

function isValidHostname(host: string): boolean {
  if (host.length === 0 || host.length > EGRESS_GRANT_MAX_HOST_CHARS) return false;
  for (const label of host.split(".")) {
    if (label.length === 0 || label.length > 63) return false;
    if (!/^[a-z0-9-]+$/.test(label)) return false;
    if (label.startsWith("-") || label.endsWith("-")) return false;
  }
  return true;
}

function isValidHost(host: string): boolean {
  return isIP(host) !== 0 || isValidHostname(host);
}

function isPort(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 1 && value <= 65_535;
}

function sign(secret: string, signingInput: string): string {
  return createHmac("sha256", secret).update(signingInput, "utf8").digest("base64url");
}

function isBase64Url(value: string): boolean {
  return value.length > 0 && /^[A-Za-z0-9_-]+$/.test(value);
}

/**
 * Parse a `host:port` authority from a CONNECT request. Rejects userinfo,
 * paths, queries, fragments, backslashes, whitespace and malformed ports so a
 * request cannot smuggle another destination or proxy chain syntax.
 */
export function parseEgressAuthority(value: string): { host: string; port: number } | undefined {
  if (typeof value !== "string" || value.length === 0 || value.length > 512) return undefined;
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u0020\u007f]/.test(value)) return undefined;
  if (/[/?#@\\]/.test(value)) return undefined;

  let hostPart: string;
  let portPart: string;
  if (value.startsWith("[")) {
    const close = value.indexOf("]");
    if (close <= 1) return undefined;
    hostPart = value.slice(1, close);
    const rest = value.slice(close + 1);
    if (!rest.startsWith(":")) return undefined;
    portPart = rest.slice(1);
    if (isIP(hostPart) !== 6) return undefined;
  } else {
    const colon = value.lastIndexOf(":");
    if (colon <= 0) return undefined;
    hostPart = value.slice(0, colon);
    portPart = value.slice(colon + 1);
    if (hostPart.includes(":")) return undefined;
  }

  if (!/^\d{1,5}$/.test(portPart)) return undefined;
  const port = Number(portPart);
  if (!isPort(port)) return undefined;

  const host = normalizeEgressHost(hostPart);
  if (!isValidHost(host)) return undefined;
  return { host, port };
}

/** Build the exact CONNECT authority for a validated plan. */
export function formatEgressAuthority(host: string, port: number): string {
  return isIP(host) === 6 ? `[${host}]:${port}` : `${host}:${port}`;
}

function validateAddressList(addresses: readonly string[], allowPrivate: boolean): string | undefined {
  if (!Array.isArray(addresses) || addresses.length === 0) return "grant has no pinned addresses";
  if (addresses.length > EGRESS_GRANT_MAX_ADDRESSES) return "grant pins too many addresses";
  const seen = new Set<string>();
  for (const address of addresses) {
    if (typeof address !== "string" || isIP(address) === 0) return "grant contains an invalid pinned address";
    if (seen.has(address)) return "grant contains duplicate pinned addresses";
    seen.add(address);
    if (!allowPrivate && isDisallowedIp(address)) return "grant pins a prohibited address";
  }
  return undefined;
}

/**
 * Mint a grant. The caller is trusted code that has already validated the
 * target; this function only enforces the grant's own structural invariants,
 * while the proxy re-enforces the address policy on every verification.
 */
export function mintEgressGrant(
  input: MintEgressGrantInput,
  secret: string,
  options: { now?: () => number; jti?: string } = {},
): MintedEgressGrant {
  assertSecret(secret);

  const host = normalizeEgressHost(input.host);
  if (host.trim() !== host || !isValidHost(host)) throw new EgressGrantError("invalid grant host");
  if (!isPort(input.port)) throw new EgressGrantError("invalid grant port");
  if (input.scheme !== "http" && input.scheme !== "https") throw new EgressGrantError("invalid grant scheme");
  if (typeof input.executionId !== "string" || input.executionId.length === 0 || input.executionId.length > 128) {
    throw new EgressGrantError("invalid execution id");
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f]/.test(input.executionId)) throw new EgressGrantError("invalid execution id");

  const addressError = validateAddressList(input.addresses, true);
  if (addressError !== undefined) throw new EgressGrantError(addressError);
  const addresses = [...input.addresses];
  if (isIP(host) !== 0 && (addresses.length !== 1 || addresses[0] !== host)) {
    throw new EgressGrantError("an IP-literal grant must pin exactly that address");
  }

  const ttlMs = Math.max(1_000, Math.min(EGRESS_GRANT_MAX_TTL_SEC * 1_000, Math.floor(input.ttlMs)));
  const nowSec = Math.floor((options.now?.() ?? Date.now()) / 1_000);
  const payload: EgressGrantPayload = {
    v: EGRESS_GRANT_VERSION,
    jti: options.jti ?? randomUUID(),
    executionId: input.executionId,
    iat: nowSec,
    exp: nowSec + Math.ceil(ttlMs / 1_000),
    host,
    port: input.port,
    addresses,
    allowPrivate: input.allowPrivate,
    scheme: input.scheme,
  };

  const encoded = Buffer.from(JSON.stringify(payload), "utf8").toString("base64url");
  const signingInput = `${EGRESS_GRANT_PREFIX}.${encoded}`;
  return { token: `${signingInput}.${sign(secret, signingInput)}`, payload };
}

const PAYLOAD_KEYS: readonly string[] = [
  "v",
  "jti",
  "executionId",
  "iat",
  "exp",
  "host",
  "port",
  "addresses",
  "allowPrivate",
  "scheme",
];

function parsePayload(raw: unknown): EgressGrantPayload | undefined {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) return undefined;
  const record = raw as Record<string, unknown>;
  const keys = Object.keys(record);
  if (keys.length !== PAYLOAD_KEYS.length || !PAYLOAD_KEYS.every((key) => keys.includes(key))) {
    return undefined;
  }
  if (record.v !== EGRESS_GRANT_VERSION) return undefined;
  if (typeof record.jti !== "string" || record.jti.length < 8 || record.jti.length > 64) return undefined;
  if (
    typeof record.executionId !== "string" ||
    record.executionId.length === 0 ||
    record.executionId.length > 128
  ) {
    return undefined;
  }
  if (typeof record.iat !== "number" || !Number.isSafeInteger(record.iat)) return undefined;
  if (typeof record.exp !== "number" || !Number.isSafeInteger(record.exp)) return undefined;
  if (typeof record.host !== "string") return undefined;
  const host = normalizeEgressHost(record.host);
  if (host !== record.host || !isValidHost(host)) return undefined;
  if (!isPort(record.port)) return undefined;
  if (!Array.isArray(record.addresses)) return undefined;
  const addresses = record.addresses;
  if (!addresses.every((address): address is string => typeof address === "string")) return undefined;
  if (typeof record.allowPrivate !== "boolean") return undefined;
  if (record.scheme !== "http" && record.scheme !== "https") return undefined;

  return {
    v: EGRESS_GRANT_VERSION,
    jti: record.jti,
    executionId: record.executionId,
    iat: record.iat,
    exp: record.exp,
    host,
    port: record.port,
    addresses: [...addresses],
    allowPrivate: record.allowPrivate,
    scheme: record.scheme,
  };
}

/**
 * Verify a grant. Every failure returns `{ valid: false }` with an internal
 * reason; callers must not return that reason to an untrusted client.
 */
export function verifyEgressGrant(
  token: string,
  secret: string,
  options: VerifyEgressGrantOptions = {},
): EgressGrantVerification {
  try {
    assertSecret(secret);
  } catch {
    return { valid: false, reason: "egress authorization secret is not configured" };
  }
  if (typeof token !== "string" || token.length === 0 || token.length > 8_192) {
    return { valid: false, reason: "malformed grant" };
  }

  const parts = token.split(".");
  if (parts.length !== 3 || parts[0] !== EGRESS_GRANT_PREFIX) {
    return { valid: false, reason: "malformed grant" };
  }
  const payloadPart = parts[1]!;
  const signaturePart = parts[2]!;
  if (!isBase64Url(payloadPart) || !isBase64Url(signaturePart)) {
    return { valid: false, reason: "malformed grant" };
  }

  const signingInput = `${EGRESS_GRANT_PREFIX}.${payloadPart}`;
  const expected = Buffer.from(sign(secret, signingInput), "base64url");
  let provided: Buffer;
  try {
    provided = Buffer.from(signaturePart, "base64url");
  } catch {
    return { valid: false, reason: "malformed grant" };
  }
  if (provided.length !== expected.length || !timingSafeEqual(provided, expected)) {
    return { valid: false, reason: "invalid signature" };
  }

  let raw: unknown;
  try {
    raw = JSON.parse(Buffer.from(payloadPart, "base64url").toString("utf8"));
  } catch {
    return { valid: false, reason: "malformed payload" };
  }
  const payload = parsePayload(raw);
  if (payload === undefined) return { valid: false, reason: "invalid payload" };

  const now = Math.floor((options.now?.() ?? Date.now()) / 1_000);
  const clockSkew = options.clockSkewSec ?? EGRESS_GRANT_CLOCK_SKEW_SEC;
  const maxTtl = options.maxTtlSec ?? EGRESS_GRANT_DEFAULT_MAX_TTL_SEC;

  if (payload.exp <= now) return { valid: false, reason: "expired grant" };
  if (payload.iat > now + clockSkew) return { valid: false, reason: "grant is not yet valid" };
  if (payload.exp - payload.iat <= 0 || payload.exp - payload.iat > maxTtl) {
    return { valid: false, reason: "grant lifetime is outside the allowed window" };
  }

  const addressError = validateAddressList(payload.addresses, payload.allowPrivate);
  if (addressError !== undefined) return { valid: false, reason: addressError };
  if (isIP(payload.host) !== 0) {
    if (payload.addresses.length !== 1 || payload.addresses[0] !== payload.host) {
      return { valid: false, reason: "an IP-literal grant must pin exactly that address" };
    }
  }

  if (options.expectedHost !== undefined) {
    if (normalizeEgressHost(options.expectedHost) !== payload.host) {
      return { valid: false, reason: "grant host does not match the request" };
    }
  }
  if (options.expectedPort !== undefined && options.expectedPort !== payload.port) {
    return { valid: false, reason: "grant port does not match the request" };
  }

  return { valid: true, payload };
}
