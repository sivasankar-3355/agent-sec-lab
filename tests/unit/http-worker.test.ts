import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { EventEmitter } from "node:events";
import {
  createServer,
  type ClientRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type RequestOptions,
  type Server,
} from "node:http";
import {
  createServer as createTcpServer,
  type AddressInfo,
  type Server as TcpServer,
  type Socket,
} from "node:net";
import { Readable } from "node:stream";
import { fileURLToPath } from "node:url";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { createEgressProxy, type EgressProxy } from "../../sandbox/egress-proxy/src/server.js";
import {
  handleSandboxStep,
  handleWorkerInput,
  type WorkerDiagnostic,
} from "../../sandbox/http-worker/src/handler.js";
import {
  NodeHttpTransport,
  parseWorkerEgressConfig,
  resolveHttpSnapshotPlan,
  selectResponseHeaders,
  tlsTunnelOptions,
  WORKER_REQUEST_HEADERS,
  type HttpSnapshotPlan,
  type HttpTransport,
  type RequestFactory,
  type TransportDependencies,
  type TransportResult,
} from "../../sandbox/http-worker/src/http-client.js";
import { mintEgressGrant } from "../../src/security/sandbox/egress-auth.js";
import type { HttpSnapshotStep, SandboxResult } from "../../src/security/protocols.js";

const SECRET = "w".repeat(40);

interface LocalStepOptions {
  host?: string;
  port: number;
  scheme?: "http" | "https";
  timeoutMs?: number;
  maxResponseBytes?: number;
}

function localStep(options: LocalStepOptions): HttpSnapshotStep {
  const host = options.host ?? "pinned.test";
  const scheme = options.scheme ?? "http";
  return {
    operation: "http.snapshot",
    request: {
      method: "GET",
      timeoutMs: options.timeoutMs ?? 2_000,
      maxResponseBytes: options.maxResponseBytes ?? 64 * 1024,
    },
    target: {
      input: host,
      canonical: `${scheme}://${host}:${options.port}/health`,
      host,
      scheme,
      port: options.port,
      addresses: ["127.0.0.1"],
      allowPrivate: true,
    },
    constraints: { maxRedirects: 0, allowPrivate: true, pinAddresses: true },
  };
}

function standardStep(overrides: Partial<HttpSnapshotStep> = {}): HttpSnapshotStep {
  return {
    operation: "http.snapshot",
    request: { method: "GET", timeoutMs: 2_000, maxResponseBytes: 64 * 1024 },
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
    ...overrides,
  };
}

function mintFor(
  target: HttpSnapshotStep["target"],
  port = target.port ?? 443,
  host = target.host,
): string {
  const scheme = target.scheme === "http" ? "http" : "https";
  return mintEgressGrant(
    {
      executionId: `exec-${randomUUID()}`,
      host,
      port,
      addresses: target.addresses,
      allowPrivate: target.allowPrivate,
      scheme,
      ttlMs: 30_000,
    },
    SECRET,
  ).token;
}

function transportFor(
  value: HttpSnapshotStep,
  deps: TransportDependencies = {},
): NodeHttpTransport {
  return new NodeHttpTransport(
    {
      proxyHost: "127.0.0.1",
      proxyPort: proxyPort,
      authorization: mintFor(value.target),
    },
    deps,
  );
}

function snapshotOf(result: SandboxResult) {
  if (result.kind !== "http_snapshot") {
    throw new Error(`expected an http_snapshot result, received ${result.kind}`);
  }
  return result.response;
}

class FakeTransport implements HttpTransport {
  readonly plans: HttpSnapshotPlan[] = [];
  constructor(private readonly result: TransportResult) {}

  async execute(plan: HttpSnapshotPlan): Promise<TransportResult> {
    this.plans.push(plan);
    return this.result;
  }
}

const silentDiagnostic: WorkerDiagnostic = () => undefined;

function handleStep(
  value: unknown,
  options: { transport: HttpTransport; diagnostic?: WorkerDiagnostic },
): Promise<SandboxResult> {
  return handleSandboxStep(value, {
    transport: options.transport,
    diagnostic: options.diagnostic ?? silentDiagnostic,
  });
}

function recordingDiagnostic(): { entries: string[]; diagnostic: WorkerDiagnostic } {
  const entries: string[] = [];
  return {
    entries,
    diagnostic: (message, detail) => {
      entries.push(detail === undefined ? message : `${message}: ${detail}`);
    },
  };
}

interface FakeReply {
  statusCode?: number;
  headers?: IncomingHttpHeaders;
  chunks?: Buffer[];
  error?: Error;
  hang?: boolean;
}

/** Minimal stand-in for a `ClientRequest`; the transport only uses `on`/`end`/`destroy`. */
class FakeRequest extends EventEmitter {
  destroyed = false;
  constructor(
    private readonly reply: FakeReply,
    private readonly onReply: (message: IncomingMessage) => void,
  ) {
    super();
  }

  end(): void {
    if (this.reply.hang === true) return;
    queueMicrotask(() => {
      if (this.reply.error !== undefined) {
        this.emit("error", this.reply.error);
        return;
      }
      this.onReply(fakeResponse(this.reply));
    });
  }

  destroy(): void {
    this.destroyed = true;
  }
}

function fakeResponse(reply: FakeReply): IncomingMessage {
  const message = Readable.from(reply.chunks ?? []) as unknown as IncomingMessage;
  (message as { statusCode?: number }).statusCode = reply.statusCode ?? 200;
  message.headers = reply.headers ?? {};
  return message;
}

function requestFactory(
  replies: readonly FakeReply[],
  optionsLog: RequestOptions[] = [],
): { factory: RequestFactory; created: FakeRequest[] } {
  const created: FakeRequest[] = [];
  let index = 0;
  const factory: RequestFactory = (options, onResponse) => {
    optionsLog.push(options);
    const reply = replies[index] ?? replies[replies.length - 1] ?? { statusCode: 200 };
    index += 1;
    const request = new FakeRequest(reply, onResponse);
    created.push(request);
    return request as unknown as ClientRequest;
  };
  return { factory, created };
}

function connectionError(message: string, code: string): Error {
  return Object.assign(new Error(message), { code });
}

/** Live proxy, tunnel target and HTTP target for integration tests. */
let proxy: EgressProxy;
let proxyPort = 0;
let tunnelServer: TcpServer;
let tunnelPort = 0;
let targetServer: Server;
let targetPort = 0;
const tunnelSockets = new Set<Socket>();
const proxyLogs: Array<Record<string, unknown> | undefined> = [];

beforeAll(async () => {
  tunnelServer = createTcpServer((socket) => {
    tunnelSockets.add(socket);
    socket.on("close", () => tunnelSockets.delete(socket));
    socket.on("error", () => undefined);
  });
  await new Promise<void>((resolve) => tunnelServer.listen(0, "127.0.0.1", resolve));
  tunnelPort = (tunnelServer.address() as AddressInfo).port;

  targetServer = createServer((_req, res) => {
    res.writeHead(200, {
      "content-type": "text/plain",
      "set-cookie": "session=secret",
      "x-internal": "hidden",
    });
    res.end("hello");
  });
  await new Promise<void>((resolve) => targetServer.listen(0, "127.0.0.1", resolve));
  targetPort = (targetServer.address() as AddressInfo).port;

  proxy = createEgressProxy({
    secret: SECRET,
    log: (event, data) => proxyLogs.push({ event, ...(data ?? {}) }),
  });
  proxyPort = (await proxy.listen(0, "127.0.0.1")).port;
});

afterAll(async () => {
  await proxy.close();
  for (const socket of tunnelSockets) socket.destroy();
  await new Promise<void>((resolve) => tunnelServer.close(() => resolve()));
  await new Promise<void>((resolve) => targetServer.close(() => resolve()));
});

const repoRoot = fileURLToPath(new URL("../..", import.meta.url));
const workerEntry = fileURLToPath(new URL("../../sandbox/http-worker/src/index.ts", import.meta.url));

interface WorkerRun {
  code: number | null;
  stdout: string;
  stderr: string;
}

function runWorker(input: string, env: NodeJS.ProcessEnv): Promise<WorkerRun> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", workerEntry], {
      cwd: repoRoot,
      env,
      stdio: ["pipe", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk: string) => {
      stdout += chunk;
    });
    child.stderr.on("data", (chunk: string) => {
      stderr += chunk;
    });
    child.on("error", reject);
    child.on("close", (code) => resolve({ code, stdout, stderr }));
    child.stdin.on("error", () => undefined);
    child.stdin.end(input);
  });
}

const baseChildEnv: NodeJS.ProcessEnv = {
  ...process.env,
  NODE_NO_WARNINGS: "1",
  SANDBOX_EGRESS_PROXY: "http://127.0.0.1:9",
  SANDBOX_EGRESS_AUTH: "v1.dummy.signature",
};

describe("http snapshot worker handler", () => {
  it("executes a valid GET snapshot and derives a pinned plan", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: { "content-type": "text/html" },
        bodySizeBytes: 1_250,
        bodyTruncated: false,
        durationMs: 240,
      },
    });

    const result = await handleWorkerInput(JSON.stringify(standardStep()), { transport });

    expect(result).toEqual({
      kind: "http_snapshot",
      response: {
        target: "https://example.test/health",
        statusCode: 200,
        headers: { "content-type": "text/html" },
        bodySizeBytes: 1_250,
        bodyTruncated: false,
        durationMs: 240,
      },
    });
    expect(transport.plans[0]).toMatchObject({
      scheme: "https",
      host: "example.test",
      port: 443,
      path: "/health",
      addresses: ["93.184.216.34"],
      timeoutMs: 2_000,
      maxResponseBytes: 64 * 1024,
      target: "https://example.test/health",
    });
  });

  it("rejects invalid JSON without executing anything", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 0,
        bodyTruncated: false,
        durationMs: 1,
      },
    });

    await expect(handleWorkerInput("{ not json", { transport })).resolves.toEqual({
      kind: "policy_rejected",
      reason: "worker input is not valid JSON",
    });
    expect(transport.plans).toHaveLength(0);
  });

  it("rejects unsupported operations and additional properties", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 0,
        bodyTruncated: false,
        durationMs: 1,
      },
    });
    const base = standardStep();
    const invalid: unknown[] = [
      { ...base, operation: "shell.exec" },
      { ...base, executable: "/bin/sh" },
      { ...base, request: { ...base.request, headers: { authorization: "secret" } } },
      { ...base, request: { ...base.request, proxy: "http://127.0.0.1:8080" } },
      { ...base, constraints: { ...base.constraints, maxRedirects: 3 } },
      { ...base, constraints: { ...base.constraints, pinAddresses: false } },
      { ...base, request: { ...base.request, method: "POST" } },
      { ...base, request: { ...base.request, timeoutMs: 60_000 } },
      { ...base, request: { ...base.request, maxResponseBytes: 1024 * 1024 } },
    ];

    for (const value of invalid) {
      await expect(handleStep(value, { transport })).resolves.toEqual({
        kind: "policy_rejected",
        reason: "worker input did not match the http.snapshot contract",
      });
    }
    expect(transport.plans).toHaveLength(0);
  });

  it("rejects canonical URL, host, scheme and port inconsistencies", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 0,
        bodyTruncated: false,
        durationMs: 1,
      },
    });
    const base = standardStep();
    const hostOnly = {
      input: base.target.input,
      canonical: "example.test",
      host: base.target.host,
      addresses: base.target.addresses,
      allowPrivate: base.target.allowPrivate,
    };
    const invalid: unknown[] = [
      { ...base, target: { ...base.target, canonical: "https://other.test/health" } },
      { ...base, target: { ...base.target, canonical: "http://example.test/health" } },
      { ...base, target: { ...base.target, canonical: "example.test" } },
      { ...base, target: { ...base.target, canonical: "https://example.test:8443/health" } },
      { ...base, target: { ...base.target, port: 8443 } },
      {
        ...base,
        target: {
          ...base.target,
          canonical: "http://93.184.216.34/",
          host: "93.184.216.34",
          scheme: "http",
          port: 80,
          addresses: ["93.184.216.35"],
        },
      },
      { ...base, target: { ...hostOnly, canonical: "example.test/health" } },
    ];

    for (const value of invalid) {
      await expect(handleStep(value, { transport })).resolves.toMatchObject({
        kind: "policy_rejected",
      });
    }
    expect(transport.plans).toHaveLength(0);
  });

  it("defaults host-only targets to HTTPS", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 0,
        bodyTruncated: false,
        durationMs: 1,
      },
    });

    const result = await handleStep(
      standardStep({
        target: {
          input: "example.test:8443",
          canonical: "example.test:8443",
          host: "example.test",
          port: 8443,
          addresses: ["93.184.216.34"],
          allowPrivate: false,
        },
      }),
      { transport },
    );

    expect(result.kind).toBe("http_snapshot");
    expect(transport.plans[0]).toMatchObject({
      scheme: "https",
      host: "example.test",
      port: 8443,
      path: "/",
    });
  });

  it("rejects private pinned addresses unless the target policy allows them", async () => {
    const rejected = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 0,
        bodyTruncated: false,
        durationMs: 1,
      },
    });
    await expect(
      handleStep(
        standardStep({ target: { ...standardStep().target, addresses: ["127.0.0.1"] } }),
        { transport: rejected },
      ),
    ).resolves.toMatchObject({ kind: "policy_rejected" });
    expect(rejected.plans).toHaveLength(0);

    const allowed = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 0,
        bodyTruncated: false,
        durationMs: 1,
      },
    });
    await expect(
      handleStep(
        standardStep({
          target: { ...standardStep().target, addresses: ["127.0.0.1"], allowPrivate: true },
          constraints: { maxRedirects: 0, allowPrivate: true, pinAddresses: true },
        }),
        { transport: allowed },
      ),
    ).resolves.toMatchObject({ kind: "http_snapshot" });
    expect(allowed.plans[0]?.addresses).toEqual(["127.0.0.1"]);
  });

  it("normalizes a transport result that violates the shared contract", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: { "set-cookie": "session=secret" },
        bodySizeBytes: 1,
        bodyTruncated: false,
        durationMs: 1,
      },
    });

    await expect(handleStep(standardStep(), { transport })).resolves.toMatchObject({
      kind: "invalid_response",
    });
  });

  it("rejects a transport that reports more body bytes than requested", async () => {
    const transport = new FakeTransport({
      kind: "response",
      response: {
        statusCode: 200,
        headers: {},
        bodySizeBytes: 2_048,
        bodyTruncated: false,
        durationMs: 1,
      },
    });

    await expect(
      handleStep(
        standardStep({ request: { method: "GET", timeoutMs: 1_000, maxResponseBytes: 1_024 } }),
        { transport },
      ),
    ).resolves.toEqual({
      kind: "invalid_response",
      reason: "sandbox response exceeded the requested size limit",
    });
  });

  it("maps transport outcomes to fixed, safe failure reasons", async () => {
    const cases: Array<[TransportResult, SandboxResult["kind"], string]> = [
      [
        { kind: "policy_rejected", detail: "proxy 403 for 10.0.0.1" },
        "policy_rejected",
        "sandbox egress request was denied by policy",
      ],
      [
        { kind: "timeout", detail: "deadline 10s at /home/worker/secret.ts" },
        "timeout",
        "sandbox request timed out",
      ],
      [
        { kind: "network_error", detail: "ECONNREFUSED 10.0.0.1:443" },
        "network_error",
        "sandbox could not complete the request",
      ],
      [
        { kind: "invalid_response", detail: "status 900 from upstream" },
        "invalid_response",
        "sandbox received an invalid HTTP response",
      ],
      [
        { kind: "worker_error", detail: "boom: /opt/worker/stack trace" },
        "worker_error",
        "sandbox worker failed",
      ],
    ];

    for (const [outcome, kind, reason] of cases) {
      const { diagnostic, entries } = recordingDiagnostic();
      const result = await handleStep(standardStep(), {
        transport: new FakeTransport(outcome),
        diagnostic,
      });
      expect(result).toEqual({ kind, reason });
      expect(JSON.stringify(result)).not.toContain("10.0.0.1");
      expect(entries.length).toBeGreaterThan(0);
    }
  });

  it("converts a thrown transport into a safe worker error", async () => {
    const transport: HttpTransport = {
      async execute() {
        throw new Error("internal path /opt/worker/src/http-client.ts");
      },
    };
    const { diagnostic, entries } = recordingDiagnostic();

    await expect(handleStep(standardStep(), { transport, diagnostic })).resolves.toEqual({
      kind: "worker_error",
      reason: "sandbox worker failed",
    });
    expect(entries.join("\n")).toContain("/opt/worker");
  });
});

describe("http snapshot worker egress configuration", () => {
  const valid = {
    SANDBOX_EGRESS_PROXY: "http://sandbox-egress-proxy:3128",
    SANDBOX_EGRESS_AUTH: "v1.payload.signature",
  };

  it("accepts only the provider-injected proxy variables", () => {
    expect(parseWorkerEgressConfig(valid)).toEqual({
      ok: true,
      config: {
        proxyHost: "sandbox-egress-proxy",
        proxyPort: 3128,
        authorization: "v1.payload.signature",
      },
    });
  });

  it("fails closed without SANDBOX_EGRESS_PROXY and SANDBOX_EGRESS_AUTH", () => {
    expect(parseWorkerEgressConfig({}).ok).toBe(false);
    expect(
      parseWorkerEgressConfig({
        HTTP_PROXY: "http://attacker:8080",
        HTTPS_PROXY: "http://attacker:8080",
        NO_PROXY: "*",
      }).ok,
    ).toBe(false);
    expect(parseWorkerEgressConfig({ ...valid, SANDBOX_EGRESS_AUTH: "" }).ok).toBe(false);
  });

  it("rejects malformed proxy URLs and grants", () => {
    for (const proxy of [
      "https://proxy:3128",
      "http://user:pass@proxy:3128",
      "http://proxy:3128/path",
      "http://proxy",
      "not a url",
    ]) {
      expect(parseWorkerEgressConfig({ ...valid, SANDBOX_EGRESS_PROXY: proxy }).ok).toBe(false);
    }
    for (const auth of ["token", "v2.a.b", "v1.a", "v1.a.b.c", "v1.$$$.$$$"]) {
      expect(parseWorkerEgressConfig({ ...valid, SANDBOX_EGRESS_AUTH: auth }).ok).toBe(false);
    }
  });
});

describe("http snapshot worker transport over the egress proxy", () => {
  it("fetches through CONNECT and returns only allowlisted headers", async () => {
    const value = localStep({ port: targetPort });
    const result = await handleStep(value, { transport: transportFor(value) });

    const response = snapshotOf(result);
    expect(response.statusCode).toBe(200);
    expect(response.headers["content-type"]).toBe("text/plain");
    expect(response.headers["set-cookie"]).toBeUndefined();
    expect(response.headers["x-internal"]).toBeUndefined();
    expect(response.bodySizeBytes).toBe(5);
    expect(response.bodyTruncated).toBe(false);
    expect(response.target).toBe(`http://pinned.test:${targetPort}/health`);
  });

  it("returns 3xx snapshots without following redirects", async () => {
    const value = localStep({ port: tunnelPort });
    const { factory, created } = requestFactory([
      {
        statusCode: 302,
        headers: { location: "https://evil.test/next", "content-type": "text/plain" },
        chunks: [Buffer.from("moved")],
      },
    ]);

    const response = snapshotOf(
      await handleStep(value, { transport: transportFor(value, { request: factory }) }),
    );

    expect(response.statusCode).toBe(302);
    expect(response.headers.location).toBe("https://evil.test/next");
    expect(created).toHaveLength(1);
  });

  it("treats HTTP 404 and 500 as successful snapshots", async () => {
    for (const statusCode of [404, 500]) {
      const value = localStep({ port: tunnelPort });
      const { factory } = requestFactory([
        { statusCode, headers: { "content-type": "text/plain" }, chunks: [Buffer.from("error")] },
      ]);
      const result = await handleStep(value, { transport: transportFor(value, { request: factory }) });
      expect(result.kind).toBe("http_snapshot");
      expect(snapshotOf(result).statusCode).toBe(statusCode);
    }
  });

  it("returns only allowlisted, lowercase, bounded headers", () => {
    const long = "a".repeat(2_000);
    const selected = selectResponseHeaders({
      "content-type": "text/html; charset=utf-8",
      "set-cookie": ["session=secret"],
      authorization: "Bearer secret",
      location: "https://example.test/next",
      server: long,
      "x-debug": "1",
      "content-length": ["1250", "1251"],
    });

    expect(selected).toEqual({
      "content-type": "text/html; charset=utf-8",
      location: "https://example.test/next",
      server: "a".repeat(1_024),
      "content-length": "1250",
    });
  });

  it("stops reading and reports truncation at the requested size limit", async () => {
    const value = localStep({ port: tunnelPort, maxResponseBytes: 32 });
    const response = fakeResponse({
      statusCode: 200,
      headers: { "content-type": "text/plain" },
      chunks: [Buffer.alloc(40)],
    });
    const factory: RequestFactory = (_options, onResponse) => {
      queueMicrotask(() => onResponse(response));
      return new FakeRequest({ hang: true }, onResponse) as unknown as ClientRequest;
    };

    const result = await handleStep(value, { transport: transportFor(value, { request: factory }) });

    expect(snapshotOf(result)).toMatchObject({ bodySizeBytes: 32, bodyTruncated: true });
    expect(response.destroyed).toBe(true);
  });

  it("reports a complete body that ends exactly at the limit", async () => {
    const value = localStep({ port: tunnelPort, maxResponseBytes: 32 });
    const { factory } = requestFactory([
      { statusCode: 200, headers: {}, chunks: [Buffer.alloc(16), Buffer.alloc(16)] },
    ]);

    const result = await handleStep(value, { transport: transportFor(value, { request: factory }) });

    expect(snapshotOf(result)).toMatchObject({ bodySizeBytes: 32, bodyTruncated: false });
  });

  it("enforces the request deadline", async () => {
    const value = localStep({ port: tunnelPort, timeoutMs: 30 });
    const { factory } = requestFactory([{ hang: true }]);
    const started = Date.now();

    const result = await handleStep(value, { transport: transportFor(value, { request: factory }) });

    expect(result).toEqual({ kind: "timeout", reason: "sandbox request timed out" });
    expect(Date.now() - started).toBeLessThan(2_000);
  });

  it("rejects an upstream response without a valid status code", async () => {
    const value = localStep({ port: tunnelPort });
    const { factory } = requestFactory([{ statusCode: 42 }]);

    await expect(
      handleStep(value, { transport: transportFor(value, { request: factory }) }),
    ).resolves.toEqual({
      kind: "invalid_response",
      reason: "sandbox received an invalid HTTP response",
    });
  });

  it("maps an upstream connection failure to a network error", async () => {
    const value = localStep({ port: tunnelPort });
    const { factory } = requestFactory([
      { error: connectionError("read ECONNRESET", "ECONNRESET") },
    ]);

    await expect(
      handleStep(value, { transport: transportFor(value, { request: factory }) }),
    ).resolves.toEqual({
      kind: "network_error",
      reason: "sandbox could not complete the request",
    });
  });

  it("rejects a destination outside the signed grant", async () => {
    const value = localStep({ port: tunnelPort });
    const transport = new NodeHttpTransport({
      proxyHost: "127.0.0.1",
      proxyPort,
      authorization: mintFor(value.target, tunnelPort, "other.test"),
    });

    await expect(handleStep(value, { transport })).resolves.toEqual({
      kind: "policy_rejected",
      reason: "sandbox egress request was denied by policy",
    });
  });

  it("rejects a replayed egress grant", async () => {
    const value = localStep({ port: targetPort });
    const token = mintFor(value.target);
    const first = await handleStep(value, {
      transport: new NodeHttpTransport({ proxyHost: "127.0.0.1", proxyPort, authorization: token }),
    });
    expect(first.kind).toBe("http_snapshot");

    const second = await handleStep(value, {
      transport: new NodeHttpTransport({ proxyHost: "127.0.0.1", proxyPort, authorization: token }),
    });
    expect(second).toEqual({
      kind: "policy_rejected",
      reason: "sandbox egress request was denied by policy",
    });
    expect(JSON.stringify(proxyLogs)).not.toContain(token);
  });

  it("fails closed when the proxy is unavailable", async () => {
    const value = localStep({ port: tunnelPort });
    const closed = createTcpServer();
    await new Promise<void>((resolve) => closed.listen(0, "127.0.0.1", resolve));
    const closedPort = (closed.address() as AddressInfo).port;
    await new Promise<void>((resolve) => closed.close(() => resolve()));

    const transport = new NodeHttpTransport({
      proxyHost: "127.0.0.1",
      proxyPort: closedPort,
      authorization: mintFor(value.target),
    });

    await expect(handleStep(value, { transport })).resolves.toMatchObject({
      kind: "network_error",
    });
  });

  it("keeps TLS verification enabled and preserves SNI", () => {
    const plan = resolveHttpSnapshotPlan(standardStep());
    const options = tlsTunnelOptions(plan, new EventEmitter() as unknown as Socket);

    expect(options.host).toBe("example.test");
    expect(options.servername).toBe("example.test");
    expect(options.rejectUnauthorized).toBeUndefined();
    expect(options.checkServerIdentity).toBeUndefined();

    const ipPlan = resolveHttpSnapshotPlan(
      standardStep({
        target: {
          input: "https://93.184.216.34/",
          canonical: "https://93.184.216.34/",
          host: "93.184.216.34",
          scheme: "https",
          port: 443,
          addresses: ["93.184.216.34"],
          allowPrivate: false,
        },
      }),
    );
    const ipOptions = tlsTunnelOptions(ipPlan, new EventEmitter() as unknown as Socket);
    expect(ipOptions.servername).toBeUndefined();
    expect(ipOptions.rejectUnauthorized).toBeUndefined();
  });

  it("does not send caller headers and derives Host from the verified target", async () => {
    // The fake factory is called with the request options the worker built.
    const optionsLog: RequestOptions[] = [];
    const { factory } = requestFactory(
      [{ statusCode: 200, headers: {}, chunks: [] }],
      optionsLog,
    );
    const value = localStep({ port: tunnelPort });
    await handleStep(value, { transport: transportFor(value, { request: factory }) });

    const headers = optionsLog[0]?.headers as Record<string, string>;
    expect(headers).toEqual({
      ...WORKER_REQUEST_HEADERS,
      host: `pinned.test:${tunnelPort}`,
    });
  });
});

describe("http snapshot worker process protocol", () => {
  it(
    "emits exactly one JSON result on stdout and nothing else",
    async () => {
      const run = await runWorker("{ not json", baseChildEnv);

      expect(run.code).toBe(0);
      expect(run.stdout.endsWith("\n")).toBe(true);
      const lines = run.stdout.trim().split("\n");
      expect(lines).toHaveLength(1);
      expect(JSON.parse(lines[0]!)).toEqual({
        kind: "policy_rejected",
        reason: "worker input is not valid JSON",
      });
      expect(run.stderr).toBe("");
    },
    20_000,
  );

  it(
    "rejects oversized stdin before parsing",
    async () => {
      const run = await runWorker("a".repeat(70 * 1024), baseChildEnv);

      expect(run.code).toBe(0);
      const lines = run.stdout.trim().split("\n");
      expect(lines).toHaveLength(1);
      expect(JSON.parse(lines[0]!)).toEqual({
        kind: "policy_rejected",
        reason: "worker input exceeds the size limit",
      });
    },
    20_000,
  );

  it(
    "fails closed without egress configuration and ignores HTTP_PROXY",
    async () => {
      const env: NodeJS.ProcessEnv = { ...baseChildEnv };
      delete env.SANDBOX_EGRESS_PROXY;
      delete env.SANDBOX_EGRESS_AUTH;
      env.HTTP_PROXY = "http://127.0.0.1:9";
      env.HTTPS_PROXY = "http://127.0.0.1:9";

      const run = await runWorker(JSON.stringify(standardStep()), env);

      expect(run.code).toBe(0);
      expect(JSON.parse(run.stdout.trim())).toEqual({
        kind: "worker_error",
        reason: "sandbox worker egress is not configured",
      });
    },
    20_000,
  );

  it(
    "completes a snapshot through the proxy end to end",
    async () => {
      const value = localStep({ port: targetPort });
      const token = mintFor(value.target);
      const env: NodeJS.ProcessEnv = {
        ...baseChildEnv,
        SANDBOX_EGRESS_PROXY: `http://127.0.0.1:${proxyPort}`,
        SANDBOX_EGRESS_AUTH: token,
      };

      const run = await runWorker(JSON.stringify(value), env);

      expect(run.code).toBe(0);
      const result = JSON.parse(run.stdout.trim()) as SandboxResult;
      expect(result.kind).toBe("http_snapshot");
      const response = snapshotOf(result);
      expect(response.statusCode).toBe(200);
      expect(response.bodySizeBytes).toBe(5);
      expect(response.target).toBe(`http://pinned.test:${targetPort}/health`);
    },
    20_000,
  );
});
