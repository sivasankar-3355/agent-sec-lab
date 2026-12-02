import { z } from "zod";

const envSchema = z.object({
  NODE_ENV: z.enum(["development", "test", "production"]).default("development"),
  LOG_LEVEL: z.enum(["trace", "debug", "info", "warn", "error", "fatal"]).default("info"),
  HTTP_HOST: z.string().trim().min(1).default("127.0.0.1"),
  HTTP_PORT: z.coerce.number().int().positive().max(65535).default(3000),
  MONGODB_URI: z.string().trim().min(1).default("mongodb://127.0.0.1:27017"),
  MONGODB_DB: z.string().trim().min(1).default("agentseclab"),
  QDRANT_URL: z.string().trim().min(1).default("http://127.0.0.1:6333"),
  REDIS_URL: z.string().trim().min(1).default("redis://127.0.0.1:6379"),
  AGENT_HOST: z.string().trim().min(1).default("127.0.0.1"),
  AGENT_PORT: z.coerce.number().int().positive().max(65535).default(3001),
  ORCHESTRATOR_A2A_URL: z.string().trim().default(""),
  RECON_A2A_URL: z.string().trim().default(""),
  KNOWLEDGE_A2A_URL: z.string().trim().default(""),
  REPORT_A2A_URL: z.string().trim().default(""),
  // Base URL of the internal Security Token Service (STS). The API gateway uses
  // it to mint run tokens; the orchestrator uses it for per-hop delegation.
  // Empty = control not wired (fail-closed: no run token can be issued).
  STS_URL: z.string().trim().default(""),
  STS_HOST: z.string().trim().min(1).default("127.0.0.1"),
  STS_PORT: z.coerce.number().int().positive().max(65535).default(3002),
  // ---- Authorization policy engine (OPA) ----
  // Remote OPA URL (e.g. http://opa:8181). Empty = embedded Rego engine used.
  OPA_URL: z.string().trim().default(""),
  // Directory holding versioned policy bundles (default: policies).
  OPA_POLICY_DIR: z.string().trim().min(1).default("policies"),
  // Policy bundle version directory (default: v1).
  OPA_POLICY_VERSION: z.string().trim().min(1).default("v1"),
  // ---- Phase 7.4 sandbox: Docker worker + egress proxy ----
  // unavailable = fail closed (sandbox_unavailable, no execution).
  // docker      = DockerSandboxProvider; all settings below are then required.
  SANDBOX_PROVIDER: z.enum(["unavailable", "docker"]).default("unavailable"),
  // Fixed worker image from trusted configuration. Pin by digest in production.
  SANDBOX_DOCKER_IMAGE: z.string().trim().default(""),
  // Internal Docker network with no external route.
  SANDBOX_DOCKER_NETWORK: z.string().trim().default("agent-sec-lab-dev_sandbox-worker-net"),
  // Docker CLI path (the only Docker API client; never mounted into workers).
  SANDBOX_DOCKER_BIN: z.string().trim().min(1).default("docker"),
  // Worker-specific seccomp profile applied by the provider on every run.
  // Relative paths are resolved from the provider process working directory.
  // Missing, invalid or permissive profiles fail startup.
  SANDBOX_SECCOMP_PROFILE: z
    .string()
    .trim()
    .min(1)
    .default("sandbox/http-worker/seccomp/worker-seccomp.json"),
  // Loaded AppArmor profile name passed to Docker. It must match the profile
  // declaration in SANDBOX_APPARMOR_PROFILE_FILE. Never a path or LLM input.
  SANDBOX_APPARMOR_PROFILE: z
    .string()
    .trim()
    .regex(/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/)
    .default("http-snapshot-worker"),
  // Checked-in AppArmor profile artifact, validated at provider startup.
  SANDBOX_APPARMOR_PROFILE_FILE: z
    .string()
    .trim()
    .min(1)
    .default("sandbox/http-worker/apparmor/http-snapshot-worker"),
  // Enforce AppArmor on every worker. Disabling it is development-only and is
  // rejected when NODE_ENV=production.
  SANDBOX_APPARMOR_REQUIRED: z
    .enum(["true", "false"])
    .default("true")
    .transform((value) => value === "true"),
  // Egress proxy the worker is told to use. The worker also requires a signed grant.
  SANDBOX_EGRESS_PROXY_URL: z.string().trim().default(""),
  // Shared HMAC secret with the egress proxy (minimum 32 bytes).
  SANDBOX_EGRESS_AUTH_SECRET: z.string().default(""),
  SANDBOX_EGRESS_AUTH_TTL_MS: z.coerce.number().int().positive().max(60_000).default(30_000),
  SANDBOX_CONTAINER_MEMORY_MB: z.coerce.number().int().positive().max(1_024).default(128),
  SANDBOX_CONTAINER_CPUS: z.coerce.number().positive().max(4).default(0.5),
  SANDBOX_CONTAINER_PIDS_LIMIT: z.coerce.number().int().positive().max(512).default(64),
  // Startup/teardown allowance around the worker's own request deadline.
  SANDBOX_CONTAINER_OVERHEAD_MS: z.coerce.number().int().nonnegative().max(10_000).default(5_000),
  SANDBOX_WORKER_MAX_STDOUT_BYTES: z.coerce.number().int().positive().max(1_048_576).default(131_072),
  SANDBOX_WORKER_MAX_STDERR_BYTES: z.coerce.number().int().positive().max(262_144).default(65_536),
  // Containers older than this are removed at provider startup (crash leftovers).
  SANDBOX_ORPHAN_MAX_AGE_MS: z.coerce.number().int().positive().max(86_400_000).default(900_000),
  // ---- Process/key separation ----
  // Optional explicit process role. The entrypoint also declares its role in
  // code; a mismatch fails startup. Accepted values: api, orchestrator, sts,
  // worker.
  PROCESS_ROLE: z.enum(["api", "orchestrator", "sts", "worker"]).optional(),
  // ---- User authentication (API gateway only, HS256) ----
  // Dedicated symmetric secret. Never shared with the STS or worker agents.
  USER_JWT_SECRET: z.string().trim().default(""),
  USER_JWT_ISS: z.string().trim().min(1).default("agent-sec-lab-user"),
  USER_JWT_AUD: z.string().trim().min(1).default("api-gateway"),
  USER_TOKEN_TTL: z.coerce.number().int().positive().max(86400).default(1800),
  // ---- Workload tokens (STS only, asymmetric RS256) ----
  STS_ISS: z.string().trim().min(1).default("agent-sec-lab"),
  STS_KEY_ID: z.string().trim().min(1).default("sts-key-v1"),
  // Private signing key: STS only. Absent anywhere else keeps fail-closed.
  STS_PRIVATE_KEY: z.string().trim().default(""),
  // Single public verification PEM (uses STS_KEY_ID) and/or a JSON map of
  // kid -> public PEM for rotation. Shared with every workload verifier.
  STS_PUBLIC_KEY: z.string().trim().default(""),
  STS_PUBLIC_KEYS: z.string().trim().default(""),
  WORKLOAD_TOKEN_TTL: z.coerce.number().int().positive().max(86400).default(300),
  RUN_TOKEN_TTL: z.coerce.number().int().positive().max(86400).default(1800),
  CHILD_TOKEN_TTL: z.coerce.number().int().positive().max(86400).default(600),
  // ---- Phase 6 resilience ----
  // Agent-to-agent HTTP calls (client deadline and server handler deadline).
  A2A_CALL_TIMEOUT_MS: z.coerce.number().int().positive().max(60_000).default(5_000),
  A2A_REQUEST_TIMEOUT_MS: z.coerce.number().int().positive().max(60_000).default(5_000),
  // Bounded retries for idempotent A2A calls (total attempts incl. first).
  A2A_RETRY_MAX_ATTEMPTS: z.coerce.number().int().positive().max(5).default(2),
  A2A_RETRY_BASE_DELAY_MS: z.coerce.number().int().positive().max(5_000).default(100),
  A2A_RETRY_MAX_DELAY_MS: z.coerce.number().int().positive().max(30_000).default(2_000),
  // Per-peer circuit breaker.
  CIRCUIT_FAILURE_THRESHOLD: z.coerce.number().int().positive().max(100).default(3),
  CIRCUIT_RECOVERY_INTERVAL_MS: z.coerce.number().int().positive().max(3_600_000).default(15_000),
  CIRCUIT_HALF_OPEN_MAX_CALLS: z.coerce.number().int().positive().max(10).default(1),
  // Worker task and optional model/memory deadlines.
  AGENT_TASK_TIMEOUT_MS: z.coerce.number().int().positive().max(3_600_000).default(120_000),
  AGENT_MAX_CONCURRENT_TASKS: z.coerce.number().int().positive().max(64).default(8),
  LLM_TIMEOUT_MS: z.coerce.number().int().positive().max(300_000).default(30_000),
  MEMORY_TIMEOUT_MS: z.coerce.number().int().positive().max(300_000).default(30_000),
}).superRefine((value, ctx) => {
  // AppArmor is a required production control. A development machine without
  // AppArmor support may opt out explicitly, but a production process may not.
  if (value.NODE_ENV === "production" && value.SANDBOX_APPARMOR_REQUIRED === false) {
    ctx.addIssue({
      code: z.ZodIssueCode.custom,
      path: ["SANDBOX_APPARMOR_REQUIRED"],
      message: "must be true when NODE_ENV=production",
    });
  }
});

export type Config = z.output<typeof envSchema>;

export function loadConfig(source: NodeJS.ProcessEnv = process.env): Config {
  const parsed = envSchema.safeParse(source);
  if (!parsed.success) {
    const detail = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`invalid environment configuration: ${detail}`);
  }
  return parsed.data;
}
