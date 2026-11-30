import {
  Agent as HttpAgent,
  request as httpRequest,
  type ClientRequest,
  type IncomingHttpHeaders,
  type IncomingMessage,
  type RequestOptions,
} from "node:http";
import { connect, isIP, type NetConnectOpts, type Socket } from "node:net";
import { connect as tlsConnect, type ConnectionOptions, type TLSSocket } from "node:tls";
import type { z } from "zod";
import {
  formatEgressAuthority,
  normalizeEgressHost,
} from "../../../src/security/sandbox/egress-auth.js";
import {
  HTTP_SNAPSHOT_HEADER_ALLOWLIST,
  HTTP_SNAPSHOT_MAX_HEADER_VALUE_CHARS,
  HTTP_SNAPSHOT_MAX_RESPONSE_BYTES,
  HTTP_SNAPSHOT_MAX_TIMEOUT_MS,
  type sandboxStepSchema,
} from "../../../src/security/sandbox/contracts.js";
import { isDisallowedIp } from "../../../src/security/tools/targets.js";

/**
 * HTTP execution for the standalone `http.snapshot` worker.
 *
 * The worker never connects to the target directly. It connects to the
 * sandbox egress proxy, authenticates with a short-lived per-execution grant,
 * and issues a single CONNECT. The proxy is the only component allowed to open
 * outbound connections and it reaches only the pinned addresses in the grant.
 *
 * TLS remains end-to-end: after CONNECT the worker performs its own TLS
 * handshake with the original hostname for SNI and certificate verification.
 * The proxy sees encrypted bytes only.
 */

/** Egress proxy configuration supplied by the trusted container runtime. */
export interface WorkerEgressConfig {
  proxyHost: string;
  proxyPort: number;
  /** Signed per-execution grant: `v1.<payload>.<hmac>`. */
  authorization: string;
}

export type WorkerEgressConfigResult =
  | { ok: true; config: WorkerEgressConfig }
  | { ok: false; reason: string };

const GRANT_PATTERN = /^v1\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$/;
const PROXY_HEAD_MAX_BYTES = 8 * 1024;

/**
 * Parse the worker's proxy configuration. Deliberately ignores HTTP_PROXY,
 * HTTPS_PROXY and NO_PROXY: only the code-owned variables injected by the
 * sandbox provider are accepted.
 */
export function parseWorkerEgressConfig(env: NodeJS.ProcessEnv): WorkerEgressConfigResult {
  const rawProxy = (env.SANDBOX_EGRESS_PROXY ?? "").trim();
  const authorization = (env.SANDBOX_EGRESS_AUTH ?? "").trim();
  if (rawProxy.length === 0 || authorization.length === 0) {
    return {
      ok: false,
      reason: "SANDBOX_EGRESS_PROXY and SANDBOX_EGRESS_AUTH are required",
    };
  }
  if (!GRANT_PATTERN.test(authorization)) {
    return { ok: false, reason: "SANDBOX_EGRESS_AUTH is not a well-formed grant" };
  }

  let url: URL;
  try {
    url = new URL(rawProxy);
  } catch {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY is not a valid URL" };
  }
  if (url.protocol !== "http:") {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY must use http://" };
  }
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY must not contain credentials or a query" };
  }
  if (url.pathname !== "/") {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY must not contain a path" };
  }
  if (url.port === "") {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY must include an explicit port" };
  }
  const proxyPort = Number(url.port);
  if (!Number.isInteger(proxyPort) || proxyPort < 1 || proxyPort > 65_535) {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY has an invalid port" };
  }
  const proxyHost = normalizeEgressHost(url.hostname);
  if (proxyHost.length === 0) {
    return { ok: false, reason: "SANDBOX_EGRESS_PROXY has an invalid host" };
  }

  return { ok: true, config: { proxyHost, proxyPort, authorization } };
}

/**
 * Output type of the shared contract schema. Using the schema's inferred type
 * (rather than the TypeScript interface) keeps validation and plan derivation
 * in sync, including optional properties.
 */
export type HttpSnapshotStepInput = z.infer<typeof sandboxStepSchema>;

/** A validated, fully pinned HTTP request plan derived from a sandbox step. */
export interface HttpSnapshotPlan {
  scheme: "http" | "https";
  host: string;
  port: number;
  path: string;
  addresses: readonly string[];
  timeoutMs: number;
  maxResponseBytes: number;
  /** Exact canonical target the caller authorized; echoed in the result. */
  target: string;
}

export interface TransportResponse {
  statusCode: number;
  headers: Record<string, string>;
  bodySizeBytes: number;
  bodyTruncated: boolean;
  durationMs: number;
}

/**
 * Transport outcome. `detail` is untrusted diagnostic text intended for
 * stderr only; it must never be copied into a structured result.
 */
export type TransportResult =
  | { kind: "response"; response: TransportResponse }
  | { kind: "policy_rejected"; detail: string }
  | { kind: "network_error"; detail: string }
  | { kind: "timeout"; detail: string }
  | { kind: "invalid_response"; detail: string }
  | { kind: "worker_error"; detail: string };

export interface HttpTransport {
  execute(plan: HttpSnapshotPlan): Promise<TransportResult>;
}

/** Injectable seam so unit tests never need live network access. */
export type RequestFactory = (
  options: RequestOptions,
  onResponse: (response: IncomingMessage) => void,
) => ClientRequest;

export interface TransportDependencies {
  connect?: (options: NetConnectOpts) => Socket;
  tlsConnect?: (options: ConnectionOptions) => TLSSocket;
  request?: RequestFactory;
  now?: () => number;
}

/**
 * Raised when a syntactically valid step is internally inconsistent or
 * violates the target policy. The message is for internal diagnostics only.
 */
export class HttpWorkerPolicyError extends Error {
  readonly code: string;

  constructor(code: string, message: string) {
    super(message);
    this.name = "HttpWorkerPolicyError";
    this.code = code;
  }
}

function reject(code: string, message: string): never {
  throw new HttpWorkerPolicyError(code, message);
}

const SCHEME_PREFIX = /^[a-z][a-z0-9+.-]*:\/\//i;
const HOST_ONLY_ILLEGAL = /[/?#@\\\s]/;

type ResolvedTargetInput = HttpSnapshotStepInput["target"];

/**
 * Parse the canonical target into a URL without ever accepting a scheme that
 * disagrees with the trusted envelope. Host-only targets (no `scheme`) default
 * to HTTPS as required by the worker protocol.
 */
function canonicalUrlFor(target: ResolvedTargetInput): URL {
  if (target.scheme === undefined) {
    if (SCHEME_PREFIX.test(target.canonical)) {
      reject("target_scheme_mismatch", "host-only target must not carry a URL scheme");
    }
    if (HOST_ONLY_ILLEGAL.test(target.canonical)) {
      reject(
        "target_not_host_only",
        "host-only target must not contain a path, query, fragment or userinfo",
      );
    }
    let url: URL;
    try {
      url = new URL(`https://${target.canonical}`);
    } catch {
      reject("target_invalid", "canonical target is not a valid host");
    }
    if (
      url.username !== "" ||
      url.password !== "" ||
      url.pathname !== "/" ||
      url.search !== "" ||
      url.hash !== ""
    ) {
      reject(
        "target_not_host_only",
        "host-only target must not contain a path, query, fragment or userinfo",
      );
    }
    return url;
  }

  let url: URL;
  try {
    url = new URL(target.canonical);
  } catch {
    reject("target_invalid", "canonical target is not a valid URL");
  }
  if (url.protocol !== `${target.scheme}:`) {
    reject("target_scheme_mismatch", "canonical URL scheme does not match the target scheme");
  }
  if (url.username !== "" || url.password !== "") {
    reject("target_userinfo", "canonical target must not contain userinfo");
  }
  if (url.hash !== "") {
    reject("target_fragment", "canonical target must not contain a fragment");
  }
  return url;
}

/**
 * Validate target consistency and derive the request plan. This is the last
 * application-level check before the CONNECT request is sent:
 *
 * - the canonical URL host/scheme/port must agree with the trusted envelope;
 * - an IP-literal target must pin exactly that literal;
 * - private/reserved addresses are rejected unless `allowPrivate`;
 * - redirects and address pinning are fixed by the contract schema.
 */
export function resolveHttpSnapshotPlan(step: HttpSnapshotStepInput): HttpSnapshotPlan {
  const target = step.target;
  const url = canonicalUrlFor(target);
  const scheme: "http" | "https" = target.scheme ?? "https";

  const host = normalizeEgressHost(target.host);
  const urlHost = normalizeEgressHost(url.hostname);
  if (urlHost !== host) {
    reject("target_host_mismatch", "canonical URL host does not match the target host");
  }

  if (isIP(host) !== 0) {
    if (target.addresses.length !== 1 || target.addresses[0] !== host) {
      reject("target_address_mismatch", "an IP-literal target must pin exactly that address");
    }
  }

  const explicitPort = url.port === "" ? undefined : Number(url.port);
  const effectivePort = explicitPort ?? (scheme === "https" ? 443 : 80);
  if (target.port === undefined) {
    if (explicitPort !== undefined) {
      reject("target_port_mismatch", "explicit canonical port is not declared on the target");
    }
  } else if (effectivePort !== target.port) {
    reject("target_port_mismatch", "canonical URL port does not match the target port");
  }

  if (!target.allowPrivate) {
    for (const address of target.addresses) {
      if (isDisallowedIp(address)) {
        reject("target_address_denied", "pinned address is not permitted by the target policy");
      }
    }
  }

  const path = `${url.pathname}${url.search}`;
  // eslint-disable-next-line no-control-regex
  if (!path.startsWith("/") || /[\u0000-\u001f\u007f]/.test(path)) {
    reject("target_path_invalid", "canonical target path is invalid");
  }

  return {
    scheme,
    host,
    port: effectivePort,
    path,
    addresses: [...target.addresses],
    timeoutMs: Math.min(step.request.timeoutMs, HTTP_SNAPSHOT_MAX_TIMEOUT_MS),
    maxResponseBytes: Math.min(step.request.maxResponseBytes, HTTP_SNAPSHOT_MAX_RESPONSE_BYTES),
    target: target.canonical,
  };
}

/** Fixed, worker-owned request headers. The caller cannot supply any. */
export const WORKER_REQUEST_HEADERS: Readonly<Record<string, string>> = {
  "user-agent": "AgentSecLab-Sandbox/1.0",
  accept: "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
  // Identity avoids transparent decompression so byte accounting matches the wire.
  "accept-encoding": "identity",
  connection: "close",
};

const ALLOWED_HEADERS = new Set<string>(HTTP_SNAPSHOT_HEADER_ALLOWLIST);

/**
 * Keep only allowlisted response headers, lowercase names and truncate values.
 * Repeated headers collapse to their first value so a worker cannot amplify
 * output through a large header block.
 */
export function selectResponseHeaders(headers: IncomingHttpHeaders): Record<string, string> {
  const selected: Record<string, string> = {};
  for (const [name, value] of Object.entries(headers)) {
    const lower = name.toLowerCase();
    if (!ALLOWED_HEADERS.has(lower) || value === undefined) continue;
    const text = Array.isArray(value) ? value[0] : value;
    if (text === undefined) continue;
    selected[lower] = text.slice(0, HTTP_SNAPSHOT_MAX_HEADER_VALUE_CHARS);
  }
  return selected;
}

/** Internal diagnostic text. Never rendered to the caller or an LLM. */
export function describeError(error: unknown): string {
  if (error instanceof Error) {
    const code = (error as NodeJS.ErrnoException).code;
    return typeof code === "string" ? `${code}: ${error.message}` : error.message;
  }
  return "unknown error";
}

/** One-shot agent that hands an already-established tunnel to the HTTP client. */
class TunnelAgent extends HttpAgent {
  constructor(private readonly tunnel: Socket) {
    super({ keepAlive: false, maxSockets: 1 });
  }

  override createConnection(): Socket {
    return this.tunnel;
  }
}

/**
 * Build the TLS options used after CONNECT. Exported for tests so the
 * verification settings can be asserted without a live TLS server.
 */
export function tlsTunnelOptions(plan: HttpSnapshotPlan, socket: Socket): ConnectionOptions {
  return {
    socket,
    host: plan.host,
    // Preserve the original hostname for SNI and certificate identity checks.
    // `rejectUnauthorized` is deliberately absent: Node defaults to true.
    ...(isIP(plan.host) === 0 ? { servername: plan.host } : {}),
  };
}

/**
 * HTTP/HTTPS transport over a CONNECT tunnel to the sandbox egress proxy.
 *
 * - One CONNECT per execution; no direct socket to the target.
 * - The proxy enforces the signed host/port/address policy.
 * - Redirects are not followed; 3xx is a normal snapshot.
 * - The body is streamed and counted, never buffered, and reading stops as
 *   soon as the configured limit is exceeded.
 */
export class NodeHttpTransport implements HttpTransport {
  constructor(
    private readonly egress: WorkerEgressConfig,
    private readonly deps: TransportDependencies = {},
  ) {}

  private now(): number {
    return this.deps.now?.() ?? Date.now();
  }

  async execute(plan: HttpSnapshotPlan): Promise<TransportResult> {
    const startedAt = this.now();
    let socket: Socket | undefined;
    let timer: ReturnType<typeof setTimeout> | undefined;

    const deadline = new Promise<TransportResult>((resolve) => {
      timer = setTimeout(() => {
        socket?.destroy(new Error("sandbox request deadline exceeded"));
        resolve({ kind: "timeout", detail: "sandbox request deadline exceeded" });
      }, plan.timeoutMs);
    });

    const work = (async (): Promise<TransportResult> => {
      const tunnel = await this.openTunnel(plan, (raw) => {
        socket = raw;
      });
      if (!tunnel.ok) return tunnel.result;
      const stream =
        plan.scheme === "https" ? await this.secureTunnel(tunnel.socket, plan) : tunnel.socket;
      return await this.exchange(plan, stream, startedAt);
    })();

    try {
      return await Promise.race([work, deadline]);
    } catch (error) {
      return { kind: "network_error", detail: describeError(error) };
    } finally {
      if (timer !== undefined) clearTimeout(timer);
      socket?.destroy();
    }
  }

  private async openTunnel(
    plan: HttpSnapshotPlan,
    onSocket: (socket: Socket) => void,
  ): Promise<{ ok: true; socket: Socket } | { ok: false; result: TransportResult }> {
    const factory = this.deps.connect ?? connect;
    const raw = factory({ host: this.egress.proxyHost, port: this.egress.proxyPort });
    onSocket(raw);
    // Prevent an unhandled error event after the exchange settles; specific
    // handlers below still receive the error.
    raw.on("error", () => undefined);

    await new Promise<void>((resolve, reject) => {
      const onConnect = (): void => {
        cleanup();
        resolve();
      };
      const onError = (error: Error): void => {
        cleanup();
        reject(error);
      };
      const cleanup = (): void => {
        raw.off("connect", onConnect);
        raw.off("error", onError);
      };
      raw.once("connect", onConnect);
      raw.once("error", onError);
    });

    const authority = formatEgressAuthority(plan.host, plan.port);
    raw.write(
      `CONNECT ${authority} HTTP/1.1\r\n` +
        `Host: ${authority}\r\n` +
        `Proxy-Authorization: Bearer ${this.egress.authorization}\r\n` +
        `Proxy-Connection: Keep-Alive\r\n\r\n`,
    );

    const statusCode = await readProxyStatus(raw);
    if (statusCode !== 200) {
      raw.destroy();
      return { ok: false, result: proxyStatusResult(statusCode) };
    }
    return { ok: true, socket: raw };
  }

  private async secureTunnel(socket: Socket, plan: HttpSnapshotPlan): Promise<TLSSocket> {
    const factory = this.deps.tlsConnect ?? tlsConnect;
    const secure = factory(tlsTunnelOptions(plan, socket));
    // The CONNECT response head was read with the socket paused. The TLS
    // handshake needs the stream flowing again.
    socket.resume();
    await new Promise<void>((resolve, reject) => {
      const onSecure = (): void => {
        cleanup();
        resolve();
      };
      const onError = (error: Error): void => {
        cleanup();
        reject(error);
      };
      const cleanup = (): void => {
        secure.off("secureConnect", onSecure);
        secure.off("error", onError);
      };
      secure.once("secureConnect", onSecure);
      secure.once("error", onError);
    });
    return secure;
  }

  private exchange(
    plan: HttpSnapshotPlan,
    stream: Socket,
    startedAt: number,
  ): Promise<TransportResult> {
    return new Promise<TransportResult>((resolve) => {
      let settled = false;
      const finish = (result: TransportResult): void => {
        if (settled) return;
        settled = true;
        resolve(result);
      };

      const agent = new TunnelAgent(stream);
      const authority = formatEgressAuthority(plan.host, plan.port);
      const defaultPort = plan.scheme === "https" ? 443 : 80;
      const hostHeader =
        plan.port === defaultPort
          ? isIP(plan.host) === 6
            ? `[${plan.host}]`
            : plan.host
          : authority;

      const options: RequestOptions = {
        method: "GET",
        host: plan.host,
        port: plan.port,
        path: plan.path,
        headers: { ...WORKER_REQUEST_HEADERS, host: hostHeader },
        setHost: false,
        agent,
      };

      const request = (this.deps.request ?? httpRequest)(options, (response) => {
        const statusCode = response.statusCode;
        if (
          statusCode === undefined ||
          !Number.isInteger(statusCode) ||
          statusCode < 100 ||
          statusCode > 599
        ) {
          finish({
            kind: "invalid_response",
            detail: "upstream response did not include a valid status code",
          });
          response.destroy();
          return;
        }

        let received = 0;
        const complete = (bodySizeBytes: number, bodyTruncated: boolean): void => {
          finish({
            kind: "response",
            response: {
              statusCode,
              headers: selectResponseHeaders(response.headers),
              bodySizeBytes,
              bodyTruncated,
              durationMs: this.now() - startedAt,
            },
          });
        };

        response.on("data", (chunk: Buffer | string) => {
          if (settled) return;
          received += typeof chunk === "string" ? Buffer.byteLength(chunk) : chunk.length;
          if (received > plan.maxResponseBytes) {
            // Report exactly the limit the caller authorized and stop reading;
            // the body is discarded, not buffered.
            complete(plan.maxResponseBytes, true);
            response.destroy();
          }
        });
        response.on("end", () => {
          if (settled) return;
          complete(Math.min(received, plan.maxResponseBytes), false);
        });
        response.on("error", (error: Error) => {
          finish({ kind: "network_error", detail: describeError(error) });
        });
        response.on("aborted", () => {
          finish({ kind: "network_error", detail: "upstream response was aborted" });
        });
      });

      request.on("error", (error: Error) => {
        finish({ kind: "network_error", detail: describeError(error) });
      });
      request.end();
      stream.resume();
    });
  }
}

function proxyStatusResult(statusCode: number): TransportResult {
  if (statusCode === 403 || statusCode === 407) {
    return { kind: "policy_rejected", detail: "egress proxy denied the destination" };
  }
  if (statusCode === 502 || statusCode === 503 || statusCode === 504) {
    return { kind: "network_error", detail: "egress proxy could not reach the destination" };
  }
  return {
    kind: "invalid_response",
    detail: `egress proxy returned unexpected status ${statusCode}`,
  };
}

/**
 * Read the proxy's CONNECT response head with a hard byte cap. Any bytes after
 * the header terminator belong to the tunnel and are pushed back.
 */
function readProxyStatus(socket: Socket): Promise<number> {
  return new Promise<number>((resolve, reject) => {
    let buffer = Buffer.alloc(0);
    let done = false;

    const cleanup = (): void => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
    };
    const onData = (chunk: Buffer): void => {
      if (done) return;
      buffer = Buffer.concat([buffer, chunk]);
      if (buffer.length > PROXY_HEAD_MAX_BYTES) {
        done = true;
        cleanup();
        reject(new Error("proxy response head exceeded the size limit"));
        return;
      }
      const index = buffer.indexOf("\r\n\r\n");
      if (index < 0) return;
      done = true;
      cleanup();
      socket.pause();
      const rest = buffer.subarray(index + 4);
      if (rest.length > 0) socket.unshift(rest);
      const firstLine = buffer.subarray(0, index).toString("latin1").split("\r\n")[0] ?? "";
      const match = /^HTTP\/1\.[01] (\d{3}) /.exec(firstLine);
      if (match === null) {
        reject(new Error("invalid proxy CONNECT response"));
        return;
      }
      resolve(Number(match[1]));
    };
    const onError = (error: Error): void => {
      if (done) return;
      done = true;
      cleanup();
      reject(error);
    };
    const onEnd = (): void => {
      if (done) return;
      done = true;
      cleanup();
      reject(new Error("proxy closed before completing the CONNECT response"));
    };

    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("end", onEnd);
  });
}
