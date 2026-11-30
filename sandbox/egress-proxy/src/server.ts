import { createServer, type IncomingMessage, type Server } from "node:http";
import { connect, isIP, type Socket } from "node:net";
import {
  parseEgressAuthority,
  verifyEgressGrant,
  type EgressGrantPayload,
} from "../../../src/security/sandbox/egress-auth.js";
import { isDisallowedIp } from "../../../src/security/tools/targets.js";

/**
 * CONNECT-only egress proxy.
 *
 * The proxy is the only component permitted to open outbound connections for
 * sandboxed workers. It never resolves a hostname: destinations come from a
 * signed, single-use, per-execution grant and are reached by the pinned IP
 * addresses in that grant.
 *
 * There is no administration endpoint and no regular HTTP proxying. A request
 * that is not a valid, authenticated CONNECT with a usable grant is rejected.
 */

export interface EgressProxyOptions {
  secret: string;
  connectTimeoutMs?: number;
  maxTunnelMs?: number;
  maxConnections?: number;
  maxHeaderBytes?: number;
  now?: () => number;
  log?: (event: string, data?: Record<string, unknown>) => void;
}

export interface EgressProxy {
  server: Server;
  listen(port: number, host?: string): Promise<{ port: number }>;
  close(): Promise<void>;
}

const MAX_GRANT_CHARS = 8_192;

export function createEgressProxy(options: EgressProxyOptions): EgressProxy {
  const connectTimeoutMs = options.connectTimeoutMs ?? 10_000;
  const maxTunnelMs = options.maxTunnelMs ?? 20_000;
  const maxConnections = options.maxConnections ?? 128;
  const maxHeaderBytes = options.maxHeaderBytes ?? 8_192;
  const now = options.now ?? Date.now;
  const log = options.log ?? (() => undefined);

  /** jti -> exp (epoch seconds). Enforces one CONNECT per execution grant. */
  const usedGrants = new Map<string, number>();
  const sockets = new Set<Socket>();

  function pruneUsedGrants(nowSec: number): void {
    for (const [jti, exp] of usedGrants) {
      if (exp <= nowSec) usedGrants.delete(jti);
    }
  }

  const server = createServer(
    {
      maxHeaderSize: maxHeaderBytes,
      requestTimeout: 5_000,
      headersTimeout: 5_000,
      keepAliveTimeout: 1_000,
    },
    (req: IncomingMessage, res) => {
      // Health is the only non-CONNECT response. This is not an HTTP proxy.
      if (req.method === "GET" && req.url === "/healthz") {
        res.writeHead(200, { "content-type": "text/plain", "cache-control": "no-store" });
        res.end("ok\n");
        return;
      }
      res.writeHead(405, { allow: "CONNECT", connection: "close" });
      res.end();
    },
  );
  server.maxConnections = maxConnections;

  server.on("connection", (socket: Socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });

  server.on("clientError", (_error, socket) => {
    // Malformed HTTP never reaches the CONNECT handler.
    socket.destroy();
  });

  server.on("connect", (req, socket, head) => {
    const client = socket as Socket;
    client.on("error", () => client.destroy());

    const reject = (status: number, reason: string, auth = false): void => {
      if (client.writable) {
        const challenge = auth
          ? 'Proxy-Authenticate: Bearer realm="sandbox-egress"\r\n'
          : "";
        client.end(
          `HTTP/1.1 ${status} ${reason}\r\n${challenge}Connection: close\r\nContent-Length: 0\r\n\r\n`,
        );
      } else {
        client.destroy();
      }
    };

    const authority = parseEgressAuthority(req.url ?? "");
    if (authority === undefined) {
      log("egress.reject", { reason: "malformed_authority" });
      reject(400, "Bad Request");
      return;
    }
    if (head.length > 0) {
      // No application bytes may precede the tunnel; refuse smuggling attempts.
      log("egress.reject", { reason: "premature_tunnel_data", host: authority.host });
      reject(400, "Bad Request");
      return;
    }

    const header = req.headers["proxy-authorization"];
    if (typeof header !== "string" || header.length > MAX_GRANT_CHARS || header.includes(",")) {
      log("egress.reject", { reason: "missing_authorization", host: authority.host });
      reject(407, "Proxy Authentication Required", true);
      return;
    }
    const match = /^Bearer ([A-Za-z0-9._-]+)$/.exec(header);
    if (match === null) {
      log("egress.reject", { reason: "malformed_authorization", host: authority.host });
      reject(407, "Proxy Authentication Required", true);
      return;
    }

    const nowMs = now();
    const nowSec = Math.floor(nowMs / 1_000);
    const verification = verifyEgressGrant(match[1]!, options.secret, {
      now,
      expectedHost: authority.host,
      expectedPort: authority.port,
    });
    if (!verification.valid) {
      const policyFailure = /host|port|address|IP-literal/i.test(verification.reason);
      log("egress.reject", {
        reason: verification.reason,
        host: authority.host,
        port: authority.port,
      });
      if (policyFailure) reject(403, "Forbidden");
      else reject(407, "Proxy Authentication Required", true);
      return;
    }

    const grant: EgressGrantPayload = verification.payload;
    pruneUsedGrants(nowSec);
    if (usedGrants.has(grant.jti)) {
      log("egress.reject", { reason: "grant_replay", host: grant.host, jti: grant.jti });
      reject(403, "Forbidden");
      return;
    }
    usedGrants.set(grant.jti, grant.exp);

    // Defense in depth: the verifier already enforced this policy.
    if (!grant.allowPrivate) {
      for (const address of grant.addresses) {
        if (isDisallowedIp(address)) {
          log("egress.reject", { reason: "address_denied", jti: grant.jti });
          reject(403, "Forbidden");
          return;
        }
      }
    }

    log("egress.connect", {
      host: grant.host,
      port: grant.port,
      jti: grant.jti,
      executionId: grant.executionId,
      addresses: grant.addresses.length,
    });

    let closed = false;
    let upstream: Socket | undefined;
    let tunnelTimer: ReturnType<typeof setTimeout> | undefined;

    const connectTimer = setTimeout(() => {
      log("egress.failed", { reason: "connect_timeout", jti: grant.jti });
      reject(504, "Gateway Timeout");
      destroy();
    }, connectTimeoutMs);

    const destroy = (): void => {
      if (closed) return;
      closed = true;
      clearTimeout(connectTimer);
      if (tunnelTimer !== undefined) clearTimeout(tunnelTimer);
      client.destroy();
      upstream?.destroy();
    };
    client.on("close", destroy);
    client.on("error", destroy);

    let index = 0;
    const connectNext = (): void => {
      if (closed) return;
      const address = grant.addresses[index];
      index += 1;
      if (address === undefined) {
        log("egress.failed", { reason: "no_address_reachable", jti: grant.jti });
        reject(502, "Bad Gateway");
        destroy();
        return;
      }

      const candidate = connect({
        host: address,
        port: grant.port,
        family: isIP(address),
      });
      upstream = candidate;
      candidate.on("error", () => candidate.destroy());

      const onConnect = (): void => {
        candidate.off("error", onError);
        if (closed) {
          candidate.destroy();
          return;
        }
        clearTimeout(connectTimer);
        client.write("HTTP/1.1 200 Connection Established\r\nProxy-Agent: AgentSecLab-Egress/1.0\r\n\r\n");
        client.pipe(candidate);
        candidate.pipe(client);
        tunnelTimer = setTimeout(destroy, maxTunnelMs);
        candidate.on("error", destroy);
        candidate.on("close", destroy);
      };
      const onError = (): void => {
        candidate.off("connect", onConnect);
        candidate.destroy();
        connectNext();
      };
      candidate.once("connect", onConnect);
      candidate.once("error", onError);
    };

    connectNext();
  });

  return {
    server,
    async listen(port: number, host = "0.0.0.0"): Promise<{ port: number }> {
      await new Promise<void>((resolve, reject) => {
        const onError = (error: Error): void => {
          server.off("listening", onListening);
          reject(error);
        };
        const onListening = (): void => {
          server.off("error", onError);
          resolve();
        };
        server.once("error", onError);
        server.once("listening", onListening);
        server.listen(port, host);
      });
      const address = server.address();
      const boundPort = typeof address === "object" && address !== null ? address.port : port;
      return { port: boundPort };
    },
    async close(): Promise<void> {
      for (const socket of sockets) socket.destroy();
      await new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}
