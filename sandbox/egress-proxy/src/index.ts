import { loadEgressProxyConfig } from "./config.js";
import { createEgressProxy } from "./server.js";

/**
 * Process entry point for the egress proxy. Listens only on its container
 * network and never prints grants or tokens.
 */

function diagnostic(event: string, data: Record<string, unknown> = {}): void {
  process.stderr.write(`${new Date().toISOString()} ${event} ${JSON.stringify(data)}\n`);
}

async function main(): Promise<void> {
  const config = loadEgressProxyConfig();
  const proxy = createEgressProxy({
    secret: config.secret,
    connectTimeoutMs: config.connectTimeoutMs,
    maxTunnelMs: config.maxTunnelMs,
    maxConnections: config.maxConnections,
    maxHeaderBytes: config.maxHeaderBytes,
    log: diagnostic,
  });

  const { port } = await proxy.listen(config.port, config.host);
  diagnostic("egress_proxy.listening", { host: config.host, port });

  const shutdown = (signal: string): void => {
    diagnostic("egress_proxy.shutdown", { signal });
    void proxy.close().finally(() => process.exit(0));
  };
  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

void main().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "unknown error";
  process.stderr.write(`egress_proxy.fatal ${JSON.stringify({ message })}\n`);
  process.exit(1);
});
