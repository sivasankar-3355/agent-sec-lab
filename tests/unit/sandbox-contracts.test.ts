import { describe, expect, it } from "vitest";
import {
  HTTP_SNAPSHOT_MAX_DURATION_MS,
  HTTP_SNAPSHOT_MAX_RESPONSE_BYTES,
  HTTP_SNAPSHOT_MAX_TIMEOUT_MS,
  httpSnapshotRequestSchema,
  httpSnapshotResponseSchema,
  parseSandboxResult,
  resolvedTargetSchema,
  sandboxConstraintsSchema,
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
      bodyTruncated: false,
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

  it("rejects non-GET methods and unbounded or non-positive limits", () => {
    for (const request of [
      { method: "POST", timeoutMs: 1_000, maxResponseBytes: 1_024 },
      { method: "GET", timeoutMs: 0, maxResponseBytes: 1_024 },
      { method: "GET", timeoutMs: 1.5, maxResponseBytes: 1_024 },
      { method: "GET", timeoutMs: HTTP_SNAPSHOT_MAX_TIMEOUT_MS + 1, maxResponseBytes: 1_024 },
      { method: "GET", timeoutMs: 1_000, maxResponseBytes: 0 },
      { method: "GET", timeoutMs: 1_000, maxResponseBytes: HTTP_SNAPSHOT_MAX_RESPONSE_BYTES + 1 },
    ]) {
      expect(httpSnapshotRequestSchema.safeParse(request).success).toBe(false);
    }

    expect(
      httpSnapshotRequestSchema.safeParse({
        method: "GET",
        timeoutMs: HTTP_SNAPSHOT_MAX_TIMEOUT_MS,
        maxResponseBytes: HTTP_SNAPSHOT_MAX_RESPONSE_BYTES,
      }).success,
    ).toBe(true);
  });

  it("requires a valid, pinned IP literal", () => {
    const step = validStep();
    for (const addresses of [
      [],
      ["example.test"],
      ["93.184.216.34", "not-an-ip"],
      Array.from({ length: 17 }, () => "93.184.216.34"),
    ]) {
      expect(
        sandboxStepSchema.safeParse({ ...step, target: { ...step.target, addresses } }).success,
      ).toBe(false);
    }
  });

  it("only allows HTTP/HTTPS schemes and a valid TCP port", () => {
    const step = validStep();
    for (const scheme of ["ftp", "file", "javascript"]) {
      expect(
        sandboxStepSchema.safeParse({ ...step, target: { ...step.target, scheme } }).success,
      ).toBe(false);
    }
    for (const port of [0, -1, 65_536, 1.5]) {
      expect(
        sandboxStepSchema.safeParse({ ...step, target: { ...step.target, port } }).success,
      ).toBe(false);
    }
    // Host-only targets may omit the scheme; the worker uses its trusted default.
    const hostOnly = {
      input: step.target.input,
      canonical: step.target.canonical,
      host: step.target.host,
      addresses: step.target.addresses,
      allowPrivate: step.target.allowPrivate,
    };
    expect(resolvedTargetSchema.safeParse(hostOnly).success).toBe(true);
  });

  it("rejects private/reserved pinned addresses when allowPrivate is false", () => {
    const step = validStep();
    for (const address of ["127.0.0.1", "10.0.0.1", "169.254.169.254", "::1"]) {
      expect(
        sandboxStepSchema.safeParse({
          ...step,
          target: { ...step.target, addresses: [address], allowPrivate: false },
        }).success,
      ).toBe(false);
    }

    expect(
      sandboxStepSchema.safeParse({
        ...step,
        target: { ...step.target, addresses: ["10.0.0.1"], allowPrivate: true },
        constraints: { ...step.constraints, allowPrivate: true },
      }).success,
    ).toBe(true);
  });

  it("disables redirects, pins addresses and keeps constraints consistent", () => {
    const step = validStep();
    expect(
      sandboxStepSchema.safeParse({ ...step, constraints: { ...step.constraints, maxRedirects: 1 } })
        .success,
    ).toBe(false);
    expect(
      sandboxStepSchema.safeParse({ ...step, constraints: { ...step.constraints, pinAddresses: false } })
        .success,
    ).toBe(false);
    expect(
      sandboxStepSchema.safeParse({
        ...step,
        constraints: { ...step.constraints, allowPrivate: true },
      }).success,
    ).toBe(false);
    expect(
      sandboxConstraintsSchema.safeParse({
        maxRedirects: 0,
        allowPrivate: false,
        pinAddresses: true,
      }).success,
    ).toBe(true);
  });

  it("treats HTTP 404 and 500 as successful snapshots", () => {
    for (const statusCode of [404, 500]) {
      const value = validResult();
      value.response.statusCode = statusCode;
      expect(sandboxResultSchema.safeParse(value).success).toBe(true);
    }
  });

  it("bounds status, duration and body size", () => {
    for (const statusCode of [99, 1000, 200.5]) {
      const value = validResult();
      value.response.statusCode = statusCode;
      expect(httpSnapshotResponseSchema.safeParse(value.response).success).toBe(false);
    }
    for (const bodySizeBytes of [-1, HTTP_SNAPSHOT_MAX_RESPONSE_BYTES + 1]) {
      const value = validResult();
      value.response.bodySizeBytes = bodySizeBytes;
      expect(httpSnapshotResponseSchema.safeParse(value.response).success).toBe(false);
    }
    for (const durationMs of [-1, HTTP_SNAPSHOT_MAX_DURATION_MS + 1]) {
      const value = validResult();
      value.response.durationMs = durationMs;
      expect(httpSnapshotResponseSchema.safeParse(value.response).success).toBe(false);
    }
  });

  it("requires an explicit bodyTruncated flag", () => {
    const truncated = validResult();
    truncated.response.bodyTruncated = true;
    expect(sandboxResultSchema.safeParse(truncated).success).toBe(true);

    const missing = validResult() as { kind: string; response: Record<string, unknown> };
    delete missing.response.bodyTruncated;
    expect(sandboxResultSchema.safeParse(missing).success).toBe(false);
    expect(
      sandboxResultSchema.safeParse({ ...validResult(), response: { ...validResult().response, bodyTruncated: "yes" } })
        .success,
    ).toBe(false);
  });

  it("rejects unselected or non-string response headers", () => {
    for (const headers of [
      { "set-cookie": "session=secret" },
      { authorization: "Bearer secret" },
      { "content-type": 42 },
    ]) {
      const value = validResult();
      const withHeaders = {
        ...value,
        response: { ...value.response, headers },
      };
      expect(sandboxResultSchema.safeParse(withHeaders).success).toBe(false);
    }
  });

  it("normalizes an untrusted legacy or malformed worker result", () => {
    expect(parseSandboxResult({ ok: true, output: { anything: true } })).toEqual({
      kind: "invalid_response",
      reason: "worker result did not match the sandbox contract",
    });
    expect(parseSandboxResult("200 OK")).toMatchObject({ kind: "invalid_response" });
    expect(parseSandboxResult({ kind: "http_snapshot", response: {}, extra: true })).toMatchObject({
      kind: "invalid_response",
    });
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
