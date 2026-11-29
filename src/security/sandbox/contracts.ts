import { z } from "zod";
import type {
  HttpSnapshotRequest,
  HttpSnapshotResponse,
  SandboxResult,
} from "../protocols.js";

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
export const HTTP_SNAPSHOT_MAX_TIMEOUT_MS = 30_000;
export const HTTP_SNAPSHOT_MAX_RESPONSE_BYTES = 256 * 1024;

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

const targetSchema = z
  .object({
    input: z.string().min(1).max(2048),
    canonical: z.string().min(1).max(2048),
    host: z.string().min(1).max(253),
    scheme: z.enum(["http", "https"]).optional(),
    port: z.number().int().min(1).max(65_535).optional(),
    // At least one pinned address is required for the worker to connect to.
    addresses: z.array(z.string().min(1).max(64)).min(1).max(16),
    allowPrivate: z.boolean(),
  })
  .strict();

const constraintsSchema = z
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

const httpSnapshotResponseSchema: z.ZodType<HttpSnapshotResponse> = z
  .object({
    target: z.string().min(1).max(2048),
    statusCode: z.number().int().min(100).max(599),
    headers: z.record(z.string().min(1).max(64), z.string().max(1024)),
    bodySizeBytes: z.number().int().nonnegative().max(HTTP_SNAPSHOT_MAX_RESPONSE_BYTES),
    durationMs: z.number().int().nonnegative().max(HTTP_SNAPSHOT_MAX_TIMEOUT_MS * 2),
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

/**
 * Serialized execution step. `operation` is a literal, so a caller cannot
 * select another operation, and the strict objects reject extra keys.
 */
export const sandboxStepSchema = z
  .object({
    operation: z.literal(HTTP_SNAPSHOT_OPERATION),
    request: httpSnapshotRequestSchema,
    target: targetSchema,
    constraints: constraintsSchema,
  })
  .strict();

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
 * thrown, so the caller always receives a typed outcome.
 */
export function parseSandboxResult(value: unknown): SandboxResult {
  const parsed = sandboxResultSchema.safeParse(value);
  if (parsed.success) return parsed.data;
  return { kind: "invalid_response", reason: "worker result did not match the sandbox contract" };
}
