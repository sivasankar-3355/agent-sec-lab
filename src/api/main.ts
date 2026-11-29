import { loadConfig } from "../core/config.js";
import { createLogger } from "../core/logger.js";
import { buildSecurityProviders } from "../security/build.js";
import { STSClient } from "../a2a/sts.js";
import { INTERNAL_MINT_SCOPE, WORKLOAD_BOOTSTRAP_SECRETS } from "../security/audience.js";
import type { RunTokenMinter } from "../security/protocols.js";
import { createApp } from "./app.js";
import { buildRuntime, disconnectStores } from "./deps.js";
import { createMemoryStores } from "../db/memory-store.js";
import { createMemoryService } from "../agents/memory.js";
import { CircuitBreaker } from "../core/resilience/circuit.js";

/**
 * The gateway authenticates to the STS with its workload identity and receives
 * a short-lived gateway workload token used only to mint run tokens. It never
 * holds the STS private key and never signs workload tokens itself.
 */
async function gatewaySTSClient(
  config: ReturnType<typeof loadConfig>,
  security: ReturnType<typeof buildSecurityProviders>,
  log: ReturnType<typeof createLogger>,
): Promise<RunTokenMinter | undefined> {
  if (config.STS_URL.length === 0) return undefined;
  // A missing or role-disallowed bootstrap credential is a configuration
  // error: fail startup instead of running without the ability to dispatch.
  const secret = await security.secrets.get(WORKLOAD_BOOTSTRAP_SECRETS.gateway);
  try {
    const bootstrap = new STSClient(config.STS_URL, { bootstrapSecret: secret.value });
    const workloadToken = await bootstrap.issue([INTERNAL_MINT_SCOPE]);
    return new STSClient(config.STS_URL, { workloadToken });
  } catch (err) {
    // Fail closed: without an STS client no run token can be minted, so run
    // dispatch will not occur.
    log.warn({ err }, "STS client unavailable; run dispatch will fail closed without run tokens");
    return undefined;
  }
}

async function start(): Promise<void> {
  const config = loadConfig();
  const log = createLogger(config.LOG_LEVEL);

  const runtime = await buildRuntime(config, log);
  const security = buildSecurityProviders(config, log, "api");
  const sts = await gatewaySTSClient(config, security, log);

  const memory = createMemoryService({
    stores: createMemoryStores(runtime.stores.mongo!, runtime.stores.qdrant!),
    runs: runtime.repos.runs,
    authz: security.authz,
    audit: security.audit,
    embedding: security.embedding,
    timeoutMs: config.MEMORY_TIMEOUT_MS,
  });

  const orchestratorBreaker = new CircuitBreaker({
    name: "a2a:orchestrator",
    failureThreshold: config.CIRCUIT_FAILURE_THRESHOLD,
    recoveryIntervalMs: config.CIRCUIT_RECOVERY_INTERVAL_MS,
    halfOpenMaxCalls: config.CIRCUIT_HALF_OPEN_MAX_CALLS,
    onStateChange: (from, to) => {
      log.warn({ from, to }, "orchestrator circuit state changed");
      void security.audit.emit({
        type: "resilience.circuit.state",
        ts: new Date().toISOString(),
        traceId: "a2a:orchestrator",
        data: { peer: "orchestrator", from, to },
      });
    },
  });

  const app = createApp({
    log,
    security,
    stores: runtime.stores,
    repos: runtime.repos,
    memory,
    ...(config.ORCHESTRATOR_A2A_URL.length > 0
      ? {
          orchestrator: {
            base: config.ORCHESTRATOR_A2A_URL,
            timeoutMs: config.A2A_CALL_TIMEOUT_MS,
            retry: {
              maxAttempts: config.A2A_RETRY_MAX_ATTEMPTS,
              baseDelayMs: config.A2A_RETRY_BASE_DELAY_MS,
              maxDelayMs: config.A2A_RETRY_MAX_DELAY_MS,
            },
            breaker: orchestratorBreaker,
          },
        }
      : {}),
    ...(sts !== undefined ? { sts } : {}),
  });

  const server = app.listen(config.HTTP_PORT, config.HTTP_HOST, () => {
    log.info({ host: config.HTTP_HOST, port: config.HTTP_PORT }, "api listening");
  });

  const shutdown = (signal: string): void => {
    log.info({ signal }, "shutting down");
    server.close(async () => {
      await disconnectStores(runtime.stores, log);
      process.exit(0);
    });
  };

  process.on("SIGTERM", () => shutdown("SIGTERM"));
  process.on("SIGINT", () => shutdown("SIGINT"));
}

start().catch((err) => {
  const fallback = createLogger("error");
  fallback.error({ err }, "failed to start");
  process.exit(1);
});
