import type { SandboxResult } from "../../../src/security/protocols.js";
import { parseSandboxResult, sandboxStepSchema } from "../../../src/security/sandbox/contracts.js";
import { redactSecrets } from "../../../src/security/tools/output.js";
import {
  describeError,
  HttpWorkerPolicyError,
  resolveHttpSnapshotPlan,
  type HttpSnapshotPlan,
  type HttpTransport,
  type TransportResult,
} from "./http-client.js";

/**
 * Process-independent worker logic.
 *
 * The handler validates the serialized step, derives a pinned request plan,
 * executes it, and converts every outcome into a contract-valid
 * `SandboxResult`. Transport failure text is deliberately dropped: only fixed,
 * code-owned reasons are returned, while diagnostics go to stderr.
 */

export type WorkerDiagnostic = (message: string, detail?: string) => void;

export interface HandlerOptions {
  /** Proxy-backed transport; the worker never connects to targets directly. */
  transport: HttpTransport;
  diagnostic?: WorkerDiagnostic;
}

/**
 * Fixed failure reasons. Nothing derived from the target, the network or the
 * worker environment is ever included here.
 */
const REASONS = {
  invalidJson: "worker input is not valid JSON",
  invalidStep: "worker input did not match the http.snapshot contract",
  policy: "worker request violates the sandbox target policy",
  timeout: "sandbox request timed out",
  network: "sandbox could not complete the request",
  invalidResponse: "sandbox received an invalid HTTP response",
  oversizedResult: "sandbox response exceeded the requested size limit",
  egressDenied: "sandbox egress request was denied by policy",
  worker: "sandbox worker failed",
} as const;

const writeDiagnostic: WorkerDiagnostic = (message, detail) => {
  const suffix = detail === undefined ? "" : `: ${redactSecrets(detail).slice(0, 512)}`;
  process.stderr.write(`http-snapshot-worker: ${message}${suffix}\n`);
};

function diagnosticOf(options: HandlerOptions): WorkerDiagnostic {
  return options.diagnostic ?? writeDiagnostic;
}

/**
 * Accept one raw JSON document (as read from stdin), parse it, and run it.
 * Invalid JSON is a policy rejection, not a crash.
 */
export async function handleWorkerInput(
  rawInput: string,
  options: HandlerOptions,
): Promise<SandboxResult> {
  let value: unknown;
  try {
    value = JSON.parse(rawInput);
  } catch {
    return { kind: "policy_rejected", reason: REASONS.invalidJson };
  }
  return handleSandboxStep(value, options);
}

/** Validate an untrusted step value and execute it. */
export async function handleSandboxStep(
  value: unknown,
  options: HandlerOptions,
): Promise<SandboxResult> {
  const parsed = sandboxStepSchema.safeParse(value);
  if (!parsed.success) {
    return { kind: "policy_rejected", reason: REASONS.invalidStep };
  }

  let plan: HttpSnapshotPlan;
  try {
    plan = resolveHttpSnapshotPlan(parsed.data);
  } catch (error) {
    const detail =
      error instanceof HttpWorkerPolicyError
        ? `${error.code}: ${error.message}`
        : describeError(error);
    diagnosticOf(options)("request rejected", detail);
    return { kind: "policy_rejected", reason: REASONS.policy };
  }

  let outcome: TransportResult;
  try {
    outcome = await options.transport.execute(plan);
  } catch (error) {
    diagnosticOf(options)("sandbox execution failed", describeError(error));
    return { kind: "worker_error", reason: REASONS.worker };
  }

  if (outcome.kind === "worker_error") {
    diagnosticOf(options)("sandbox worker failure", outcome.detail);
    return { kind: "worker_error", reason: REASONS.worker };
  }
  if (outcome.kind !== "response") {
    diagnosticOf(options)(`sandbox request failed (${outcome.kind})`, outcome.detail);
    switch (outcome.kind) {
      case "policy_rejected":
        return { kind: "policy_rejected", reason: REASONS.egressDenied };
      case "timeout":
        return { kind: "timeout", reason: REASONS.timeout };
      case "invalid_response":
        return { kind: "invalid_response", reason: REASONS.invalidResponse };
      case "network_error":
        return { kind: "network_error", reason: REASONS.network };
    }
  }

  const response = outcome.response;
  if (response.bodySizeBytes > plan.maxResponseBytes) {
    diagnosticOf(options)(
      "sandbox response exceeded the requested size limit",
      `bodySizeBytes=${response.bodySizeBytes} limit=${plan.maxResponseBytes}`,
    );
    return { kind: "invalid_response", reason: REASONS.oversizedResult };
  }

  // Final boundary check: even our own result is parsed against the shared
  // contract before it is serialized.
  const result = parseSandboxResult({
    kind: "http_snapshot",
    response: {
      target: plan.target,
      statusCode: response.statusCode,
      headers: response.headers,
      bodySizeBytes: response.bodySizeBytes,
      bodyTruncated: response.bodyTruncated,
      durationMs: response.durationMs,
    },
  });
  if (result.kind !== "http_snapshot") {
    diagnosticOf(options)("worker produced an invalid result", result.reason);
  }
  return result;
}
