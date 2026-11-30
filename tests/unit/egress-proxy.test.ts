import { once } from "node:events";
import { createServer as createHttpServer, type Server } from "node:http";
import { connect as netConnect, type AddressInfo, type Socket } from "node:net";
import { randomUUID } from "node:crypto";
import { afterAll, afterEach, beforeAll, describe, expect, it } from "vitest";
import { createEgressProxy, type EgressProxy } from "../../sandbox/egress-proxy/src/server.js";
import {
  mintEgressGrant,
  type MintEgressGrantInput,
} from "../../src/security/sandbox/egress-auth.js";

const SECRET = "p".repeat(40);

let proxy: EgressProxy;
let proxyPort = 0;
let target: Server;
let targetPort = 0;
const sockets = new Set<Socket>();
const logs: Array<Record<string, unknown>> = [];

function track(socket: Socket): Socket {
  sockets.add(socket);
  socket.on("close", () => sockets.delete(socket));
  socket.on("error", () => undefined);
  return socket;
}

function grant(overrides: Partial<MintEgressGrantInput> = {}): string {
  return mintEgressGrant(
    {
      executionId: randomUUID(),
      host: "pinned.test",
      port: targetPort,
      addresses: ["127.0.0.1"],
      allowPrivate: true,
      scheme: "http",
      ttlMs: 30_000,
      ...overrides,
    },
    SECRET,
  ).token;
}

/** Send a CONNECT and return the proxy status plus the open tunnel socket. */
async function connectViaProxy(
  authority: string,
  authorization?: string,
): Promise<{ socket: Socket; status: number }> {
  const socket = track(netConnect({ host: "127.0.0.1", port: proxyPort }));
  await once(socket, "connect");
  const lines = [`CONNECT ${authority} HTTP/1.1`, `Host: ${authority}`];
  if (authorization !== undefined) lines.push(`Proxy-Authorization: ${authorization}`);
  socket.write(`${lines.join("\r\n")}\r\n\r\n`);
  return { socket, status: await readConnectStatus(socket) };
}

function readConnectStatus(socket: Socket): Promise<number> {
  return new Promise<number>((resolve) => {
    let buffer = Buffer.alloc(0);
    const finish = (status: number): void => {
      socket.off("data", onData);
      socket.off("error", onError);
      socket.off("end", onEnd);
      socket.pause();
      resolve(status);
    };
    const onData = (chunk: Buffer): void => {
      buffer = Buffer.concat([buffer, chunk]);
      const index = buffer.indexOf("\r\n\r\n");
      if (index < 0) return;
      const rest = buffer.subarray(index + 4);
      if (rest.length > 0) socket.unshift(rest);
      const match = /^HTTP\/1\.1 (\d{3})/.exec(buffer.subarray(0, index).toString("latin1"));
      finish(match === null ? 0 : Number(match[1]));
    };
    const onError = (): void => finish(0);
    const onEnd = (): void => finish(0);
    socket.on("data", onData);
    socket.on("error", onError);
    socket.on("end", onEnd);
  });
}

function readAll(socket: Socket): Promise<string> {
  return new Promise<string>((resolve, reject) => {
    const chunks: Buffer[] = [];
    socket.on("data", (chunk: Buffer) => chunks.push(chunk));
    socket.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    socket.on("error", reject);
    socket.resume();
  });
}

beforeAll(async () => {
  target = createHttpServer((_req, res) => {
    res.writeHead(200, { "content-type": "text/plain" });
    res.end("hello from target");
  });
  await new Promise<void>((resolve) => target.listen(0, "127.0.0.1", resolve));
  targetPort = (target.address() as AddressInfo).port;

  proxy = createEgressProxy({
    secret: SECRET,
    connectTimeoutMs: 2_000,
    maxTunnelMs: 5_000,
    log: (event, data) => logs.push({ event, ...(data ?? {}) }),
  });
  proxyPort = (await proxy.listen(0, "127.0.0.1")).port;
});

afterEach(() => {
  for (const socket of sockets) socket.destroy();
  sockets.clear();
});

afterAll(async () => {
  await proxy.close();
  await new Promise<void>((resolve) => target.close(() => resolve()));
});

describe("egress proxy", () => {
  it("serves a health endpoint but is not an HTTP proxy", async () => {
    const health = await fetch(`http://127.0.0.1:${proxyPort}/healthz`);
    expect(health.status).toBe(200);
    expect(await health.text()).toBe("ok\n");

    const regular = await fetch(`http://127.0.0.1:${proxyPort}/`);
    expect(regular.status).toBe(405);
    expect(regular.headers.get("allow")).toBe("CONNECT");
  });

  it("tunnels to the pinned IP without resolving the hostname", async () => {
    const token = grant();
    const { socket, status } = await connectViaProxy(`pinned.test:${targetPort}`, `Bearer ${token}`);
    expect(status).toBe(200);

    socket.write(
      `GET /tunnel HTTP/1.1\r\nHost: pinned.test:${targetPort}\r\nConnection: close\r\n\r\n`,
    );
    const response = await readAll(socket);
    expect(response).toContain("HTTP/1.1 200");
    expect(response).toContain("hello from target");
  });

  it("rejects a missing, malformed, expired or tampered grant", async () => {
    const missing = await connectViaProxy(`pinned.test:${targetPort}`);
    expect(missing.status).toBe(407);

    const malformed = await connectViaProxy(
      `pinned.test:${targetPort}`,
      "Basic dXNlcjpwYXNz",
    );
    expect(malformed.status).toBe(407);

    const expired = mintEgressGrant(
      {
        executionId: randomUUID(),
        host: "pinned.test",
        port: targetPort,
        addresses: ["127.0.0.1"],
        allowPrivate: true,
        scheme: "http",
        ttlMs: 1_000,
      },
      SECRET,
      { now: () => Date.now() - 60_000 },
    ).token;
    const expiredResult = await connectViaProxy(
      `pinned.test:${targetPort}`,
      `Bearer ${expired}`,
    );
    expect(expiredResult.status).toBe(407);

    const token = grant();
    const parts = token.split(".");
    const tampered = `${parts[0]}.${parts[1]!.slice(0, -1)}A.${parts[2]}`;
    const tamperedResult = await connectViaProxy(
      `pinned.test:${targetPort}`,
      `Bearer ${tampered}`,
    );
    expect(tamperedResult.status).toBe(407);
  });

  it("rejects a destination outside the signed host or port", async () => {
    const token = grant();
    const wrongHost = await connectViaProxy(
      `other.test:${targetPort}`,
      `Bearer ${token}`,
    );
    expect(wrongHost.status).toBe(403);

    const wrongPort = await connectViaProxy(`pinned.test:1`, `Bearer ${grant()}`);
    expect(wrongPort.status).toBe(403);
  });

  it("rejects loopback, private, link-local and IPv4-mapped destinations", async () => {
    const cases = [
      grant({ host: "loopback.test", addresses: ["127.0.0.1"], allowPrivate: false }),
      grant({ host: "private.test", addresses: ["10.0.0.1"], allowPrivate: false }),
      grant({ host: "metadata.test", addresses: ["169.254.169.254"], allowPrivate: false }),
      grant({ host: "mapped.test", addresses: ["::ffff:127.0.0.1"], allowPrivate: false }),
      grant({ host: "v6.test", addresses: ["::1"], allowPrivate: false }),
      grant({ host: "multicast.test", addresses: ["224.0.0.1"], allowPrivate: false }),
    ];
    for (const token of cases) {
      const { status } = await connectViaProxy(
        `pinned.test:${targetPort}`,
        `Bearer ${token}`,
      );
      expect(status).toBe(403);
    }
  });

  it("allows a private destination only when the grant permits it", async () => {
    const { socket, status } = await connectViaProxy(
      `private.test:${targetPort}`,
      `Bearer ${grant({ host: "private.test", addresses: ["127.0.0.1"], allowPrivate: true })}`,
    );
    expect(status).toBe(200);
    socket.destroy();
  });

  it("rejects a replayed grant", async () => {
    const token = grant();
    const first = await connectViaProxy(`pinned.test:${targetPort}`, `Bearer ${token}`);
    expect(first.status).toBe(200);

    const second = await connectViaProxy(`pinned.test:${targetPort}`, `Bearer ${token}`);
    expect(second.status).toBe(403);
  });

  it("rejects malformed CONNECT requests and proxy chaining syntax", async () => {
    for (const authority of [
      "pinned.test",
      "user@other-proxy.test:3128",
      "pinned.test:3128/path",
      "other-proxy.test:3128",
    ]) {
      const { status } = await connectViaProxy(authority, `Bearer ${grant()}`);
      expect([0, 400, 403]).toContain(status);
    }
  });

  it("never logs the grant token", async () => {
    const token = grant();
    const { status } = await connectViaProxy(`pinned.test:${targetPort}`, `Bearer ${token}`);
    expect(status).toBe(200);
    expect(JSON.stringify(logs)).not.toContain(token);
  });
});
