import { isIP } from "node:net";
import { z } from "zod";
import type {
  HttpSnapshotRequest,
  HttpSnapshotResponse,
  SandboxResult,
} from "../protocols.js";
import { isDisallowedIp } from "../tools/targets.js";

/**
 * Runtime contracts for the sandbox boundary.
 *
 * The TypeScript interfaces in `protocols.ts` describe the shape the code
 * expects. A future worker communicates as serialized JSON, which may not match
 * those interfaces at runtime, so every value crossing the boundary is parsed
 * with these schemas. Unknown fields are rejected: the request cannot smuggle
 * headers, proxy settings, Docker options or pinned addresses.
 */

/** The only operation supported by the initial Docker HTTP worker. */
export const HTTP_SNAPSHOT_OPERATION = "http.snapshot" as const;

/** Hard ceilings; the per-step request is clamped below these values. */
export const HTTP_SNAPSHOT_MAX_TIMEOUT_MS = 10_000;
export const HTTP_SNAPSHOT_MAX_RESPONSE_BYTES = 256 * 1024;
/** Request timeout plus bounded worker/container overhead. */
export const HTTP_SNAPSHOT_MAX_DURATION_MS = 15_000;
export const HTTP_SNAPSHOT_MAX_ADDRESSES = 16;
export const HTTP_SNAPSHOT_MAX_HEADER_VALUE_CHARS = 1024;

/**
 * Response headers the worker may return. Everything else (set-cookie,
 * authorization, custom headers, ...) stays inside the sandbox. Names are
 * lowercase; a worker that returns another header produces an invalid result.
 */
export const HTTP_SNAPSHOT_HEADER_ALLOWLIST: readonly string[] = [
  "cache-control",
  "content-length",
  "content-type",
  "location",
  "server",
];

/** A pinned address must be an IP literal, never a hostname the worker re-resolves. */
const ipAddressSchema = z
  .string()
  .min(1)
  .max(64)
  .refine((value) => isIP(value) !== 0, {
    message: "pinned address must be a valid IP literal",
  });

/**
 * The trusted target envelope. `scheme` is optional for host-only targets; when
 * present it may only be HTTP or HTTPS. Pinned addresses must be valid IP
 * literals, and private/reserved addresses are rejected unless the trusted
 * target policy explicitly allows them.
 */
export const resolvedTargetSchema = z
  .object({
    input: z.string().min(1).max(2048),
    canonical: z.string().min(1).max(2048),
    host: z.string().min(1).max(253),
    scheme: z.enum(["http", "https"]).optional(),
    port: z.number().int().min(1).max(65_535).optional(),
    addresses: z.array(ipAddressSchema).min(1).max(HTTP_SNAPSHOT_MAX_ADDRESSES),
    allowPrivate: z.boolean(),
  })
  .strict()
  .superRefine((target, ctx) => {
    if (target.allowPrivate) return;
    target.addresses.forEach((address, index) => {
      if (isDisallowedIp(address)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["addresses", index],
          message: "pinned address is not permitted when allowPrivate is false",
        });
      }
    });
  });

/** Redirects are always off and addresses are always pinned. */
export const sandboxConstraintsSchema = z
  .object({
    maxRedirects: z.literal(0),
    allowPrivate: z.boolean(),
    pinAddresses: z.literal(true),
  })
  .strict();

export const httpSnapshotRequestSchema: z.ZodType<HttpSnapshotRequest> = z
  .object({
    method: z.literal("GET"),
    timeoutMs: z.number().int().min(1).max(HTTP_SNAPSHOT_MAX_TIMEOUT_MS),
    maxResponseBytes: z.number().int().min(1).max(HTTP_SNAPSHOT_MAX_RESPONSE_BYTES),
  })
  .strict();

/**
 * Serialized execution step. `operation` is a literal, so a caller cannot
 * select another operation, and the strict objects reject extra keys. The
 * constraints must not contradict the trusted target's private-address policy.
 */
export const httpSnapshotStepSchema = z
  .object({
    operation: z.literal(HTTP_SNAPSHOT_OPERATION),
    request: httpSnapshotRequestSchema,
    target: resolvedTargetSchema,
    constraints: sandboxConstraintsSchema,
  })
  .strict()
  .superRefine((step, ctx) => {
    if (step.constraints.allowPrivate !== step.target.allowPrivate) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ["constraints", "allowPrivate"],
        message: "sandbox constraints must match the target private-address policy",
      });
    }
  });

/** Closed union of supported sandbox operations (one today). */
export const sandboxStepSchema = httpSnapshotStepSchema;

/**
 * A completed HTTP exchange. The body is never returned; only allowlisted
 * headers and its size are exposed. `statusCode` is data, not an execution
 * outcome: 4xx/5xx are successful snapshots. `bodyTruncated` is required so a
 * caller can tell a complete body from one cut off at `maxResponseBytes`.
 */
export const httpSnapshotResponseSchema: z.ZodType<HttpSnapshotResponse> = z
  .object({
    target: z.string().min(1).max(2048),
    statusCode: z.number().int().min(100).max(599),
    headers: z.record(
      z.string().min(1).max(64),
      z.string().max(HTTP_SNAPSHOT_MAX_HEADER_VALUE_CHARS),
    ),
    bodySizeBytes: z.number().int().nonnegative().max(HTTP_SNAPSHOT_MAX_RESPONSE_BYTES),
    bodyTruncated: z.boolean(),
    durationMs: z.number().int().nonnegative().max(HTTP_SNAPSHOT_MAX_DURATION_MS),
  })
  .strict()
  .superRefine((response, ctx) => {
    for (const name of Object.keys(response.headers)) {
      if (!HTTP_SNAPSHOT_HEADER_ALLOWLIST.includes(name)) {
        ctx.addIssue({
          code: z.ZodIssueCode.custom,
          path: ["headers", name],
          message: "response header is not on the sandbox allowlist",
        });
      }
    }
  });

const failureReason = z.string().min(1).max(512);

export const sandboxResultSchema: z.ZodType<SandboxResult> = z.discriminatedUnion("kind", [
  z.object({ kind: z.literal("http_snapshot"), response: httpSnapshotResponseSchema }).strict(),
  z.object({ kind: z.literal("policy_rejected"), reason: failureReason }).strict(),
  z.object({ kind: z.literal("network_error"), reason: failureReason }).strict(),
  z.object({ kind: z.literal("timeout"), reason: failureReason }).strict(),
  z.object({ kind: z.literal("worker_error"), reason: failureReason }).strict(),
  z.object({ kind: z.literal("invalid_response"), reason: failureReason }).strict(),
]);

/**
 * Validate an untrusted worker result. A payload that does not match the
 * contract is normalized to `invalid_response` instead of being trusted or
 * thrown, so the caller always receives a typed outcome. The fixed reason
 * contains no worker-supplied text.
 */
export function parseSandboxResult(value: unknown): SandboxResult {
  const parsed = sandboxResultSchema.safeParse(value);
  if (parsed.success) return parsed.data;
  return { kind: "invalid_response", reason: "worker result did not match the sandbox contract" };
}
