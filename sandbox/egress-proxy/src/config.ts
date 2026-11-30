/**
 * Minimal configuration for the egress proxy. The proxy deliberately has no
 * access to application configuration, databases or credentials: only the
 * shared egress-authorization secret and its own listener bounds.
 */

export interface EgressProxyConfig {
  host: string;
  port: number;
  secret: string;
  connectTimeoutMs: number;
  maxTunnelMs: number;
  maxConnections: number;
  maxHeaderBytes: number;
}

function integer(
  env: NodeJS.ProcessEnv,
  name: string,
  fallback: number,
  min: number,
  max: number,
): number {
  const raw = env[name]?.trim();
  if (raw === undefined || raw.length === 0) return fallback;
  if (!/^\d+$/.test(raw)) throw new Error(`${name} must be an integer`);
  const value = Number(raw);
  if (!Number.isSafeInteger(value) || value < min || value > max) {
    throw new Error(`${name} must be between ${min} and ${max}`);
  }
  return value;
}

export function loadEgressProxyConfig(env: NodeJS.ProcessEnv = process.env): EgressProxyConfig {
  const secret = env.SANDBOX_EGRESS_AUTH_SECRET ?? "";
  if (Buffer.byteLength(secret, "utf8") < 32) {
    throw new Error("SANDBOX_EGRESS_AUTH_SECRET must be at least 32 bytes");
  }

  const host = (env.EGRESS_PROXY_HOST ?? "0.0.0.0").trim();
  if (host.length === 0) throw new Error("EGRESS_PROXY_HOST must not be empty");

  return {
    host,
    port: integer(env, "EGRESS_PROXY_PORT", 3128, 1, 65_535),
    secret,
    // Connection establishment budget for one CONNECT, including address failover.
    connectTimeoutMs: integer(env, "EGRESS_PROXY_CONNECT_TIMEOUT_MS", 10_000, 500, 30_000),
    // Hard cap on a tunnel's lifetime; independent of the worker's own deadline.
    maxTunnelMs: integer(env, "EGRESS_PROXY_MAX_TUNNEL_MS", 20_000, 1_000, 120_000),
    maxConnections: integer(env, "EGRESS_PROXY_MAX_CONNECTIONS", 128, 1, 1_024),
    maxHeaderBytes: integer(env, "EGRESS_PROXY_MAX_HEADER_BYTES", 8_192, 1_024, 32_768),
  };
}
