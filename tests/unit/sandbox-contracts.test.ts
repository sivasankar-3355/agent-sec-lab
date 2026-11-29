import { describe, expect, it } from "vitest";
import {
  HTTP_SNAPSHOT_MAX_RESPONSE_BYTES,
  HTTP_SNAPSHOT_MAX_TIMEOUT_MS,
  httpSnapshotRequestSchema,
  parseSandboxResult,
  sandboxResultSchema,
  sandboxStepSchema,
} from "../../src/security/sandbox/contracts.js";

function validStep() {
  return {
    operation: "http.snapshot",
    request: { method: "GET", timeoutMs: 5_000, maxResponseBytes: 64 * 1024 },
    target: {
      input: "https://example.test/health",
      canonical: "https://example.test/health",
      host: "example.test",
      scheme: "https",
      port: 443,
      addresses: ["93.184.216.34"],
      allowPrivate: false,
    },
    constraints: { maxRedirects: 0, allowPrivate: false, pinAddresses: true },
  };
}

function validResult() {
  return {
    kind: "http_snapshot",
    response: {
      target: "https://example.test/health",
      statusCode: 200,
      headers: { "content-type": "text/plain" },
      bodySizeBytes: 12,
      durationMs: 34,
    },
  };
}

describe("sandbox HTTP snapshot contracts", () => {
  it("accepts a well-formed step", () => {
    expect(sandboxStepSchema.safeParse(validStep()).success).toBe(true);
  });

  it("rejects a request that tries to add headers, proxy or pinned addresses", () => {
    const step = validStep();
    const withHeaders = {
      ...step,
      request: {
        ...step.request,
        headers: { authorization: "secret" },
      },
    };
    const withProxy = { ...step, request: { ...step.request, proxy: "http://169.254.169.254:80" } };
    const withAddresses = { ...step, request: { ...step.request, addresses: ["10.0.0.1"] } };

    expect(sandboxStepSchema.safeParse(withHeaders).success).toBe(false);
    expect(sandboxStepSchema.safeParse(withProxy).success).toBe(false);
    expect(sandboxStepSchema.safeParse(withAddresses).success).toBe(false);
  });

  it("rejects non-GET methods and out-of-range limits", () => {
    expect(
      httpSnapshotRequestSchema.safeParse({ method: "POST", timeoutMs: 1_000, maxResponseBytes: 1_024 })
        .success,
    ).toBe(false);
    expect(
      httpSnapshotRequestSchema.safeParse({ method: "GET", timeoutMs: 0, maxResponseBytes: 1_024 })
        .success,
    ).toBe(false);
    expect(
      httpSnapshotRequestSchema.safeParse({
        method: "GET",
        timeoutMs: HTTP_SNAPSHOT_MAX_TIMEOUT_MS + 1,
        maxResponseBytes: 1_024,
      }).success,
    ).toBe(false);
    expect(
      httpSnapshotRequestSchema.safeParse({
        method: "GET",
        timeoutMs: 1_000,
        maxResponseBytes: HTTP_SNAPSHOT_MAX_RESPONSE_BYTES + 1,
      }).success,
    ).toBe(false);
  });

  it("requires a pinned, non-empty target and fixed redirect policy", () => {
    const step = validStep();
    expect(
      sandboxStepSchema.safeParse({ ...step, target: { ...step.target, addresses: [] } }).success,
    ).toBe(false);
    expect(
      sandboxStepSchema.safeParse({ ...step, constraints: { ...step.constraints, maxRedirects: 1 } })
        .success,
    ).toBe(false);
    expect(
      sandboxStepSchema.safeParse({ ...step, constraints: { ...step.constraints, pinAddresses: false } })
        .success,
    ).toBe(false);
  });

  it("treats HTTP 404 and 500 as successful snapshots", () => {
    for (const statusCode of [404, 500]) {
      const value = validResult();
      value.response.statusCode = statusCode;
      expect(sandboxResultSchema.safeParse(value).success).toBe(true);
    }
  });

  it("rejects unselected response headers", () => {
    const value = validResult();
    const withCookie = {
      ...value,
      response: {
        ...value.response,
        headers: { "set-cookie": "session=secret" },
      },
    };
    expect(sandboxResultSchema.safeParse(withCookie).success).toBe(false);
  });

  it("normalizes an untrusted legacy or malformed worker result", () => {
    expect(parseSandboxResult({ ok: true, output: { anything: true } })).toEqual({
      kind: "invalid_response",
      reason: "worker result did not match the sandbox contract",
    });
    expect(parseSandboxResult("200 OK")).toMatchObject({ kind: "invalid_response" });
  });

  it("keeps each failure category distinct", () => {
    for (const kind of [
      "policy_rejected",
      "network_error",
      "timeout",
      "worker_error",
      "invalid_response",
    ] as const) {
      expect(parseSandboxResult({ kind, reason: "worker detail" })).toEqual({
        kind,
        reason: "worker detail",
      });
    }
  });
});
