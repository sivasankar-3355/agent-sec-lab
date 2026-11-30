import { readFileSync } from "node:fs";
import type { Logger } from "pino";
import type { Config } from "../core/config.js";
import { failClosedProviders, type FailClosedSecurityProviders } from "./defaults.js";
import { JwtTokenService, JwtVerifier, publicKeyFromPrivate } from "./jwt-issuer.js";
import { UserAuthService } from "./user-jwt.js";
import { createOpaAuthorizationProvider } from "./opa/provider.js";
import { EnvSecretProvider, secretNamesForRole } from "./secrets.js";
import { parseProcessRole, type ProcessRole } from "./roles.js";
import {
  DockerSandboxProvider,
  SpawnDockerRunner,
  dockerSandboxConfigFrom,
  isDigestPinnedImage,
} from "./sandbox/docker-provider.js";

/** Resolve a PEM from inline text or a `file:`-prefixed path. */
export function resolvePem(value: string): string | undefined {
  const trimmed = value.trim();
  if (trimmed.length === 0) return undefined;
  if (trimmed.startsWith("file:")) {
    return readFileSync(trimmed.replace(/^file:/, ""), "utf8").trim();
  }
  return trimmed;
}

function asPublicPem(pem: string): string {
  return pem.includes("PRIVATE KEY") ? publicKeyFromPrivate(pem) : pem;
}

function parsePublicKeyMap(
  encoded: string,
  keyId: string,
  singlePem?: string,
  signingPem?: string,
): Map<string, string> {
  const keys = new Map<string, string>();
  const raw = encoded.trim();
  if (raw.length > 0) {
    const parsed = JSON.parse(raw) as Record<string, string>;
    for (const [kid, pem] of Object.entries(parsed)) keys.set(kid, asPublicPem(pem));
  }
  if (singlePem !== undefined && !keys.has(keyId)) keys.set(keyId, asPublicPem(singlePem));
  if (keys.size === 0 && signingPem !== undefined) keys.set(keyId, asPublicPem(signingPem));
  return keys;
}

function assertRoleKeySeparation(
  role: ProcessRole,
  signingPem: string | undefined,
  userSecret: string,
): void {
  if (role === "sts") {
    if (signingPem === undefined) {
      throw new Error("process role 'sts' requires STS_PRIVATE_KEY");
    }
    if (userSecret.length > 0) {
      throw new Error("process role 'sts' must not load USER_JWT_SECRET");
    }
    return;
  }

  if (signingPem !== undefined) {
    throw new Error(`process role '${role}' must not load STS_PRIVATE_KEY`);
  }
  if (role !== "api" && userSecret.length > 0) {
    throw new Error(`process role '${role}' must not load USER_JWT_SECRET`);
  }
}

/**
 * Build security providers from configuration with explicit process-role key
 * separation:
 *
 * - `sts`          -> `STS_PRIVATE_KEY` + public key, workload issuer only.
 * - `api`          -> `USER_JWT_SECRET` + STS public key, user auth + verifier.
 * - `orchestrator` -> STS public key only (verifier; never signs).
 * - `worker`       -> STS public key only (verifier; never signs).
 *
 * The role is supplied by the process entrypoint in code. `PROCESS_ROLE` may
 * be set as an additional deployment guard; a mismatch fails startup. Invalid
 * key material (for example a signing key in a worker process) fails closed at
 * boot instead of being silently ignored.
 */
export function buildSecurityProviders(
  config: Config,
  log: Logger,
  role: ProcessRole = "api",
  env: NodeJS.ProcessEnv = process.env,
): FailClosedSecurityProviders {
  const declaredRole = parseProcessRole(config.PROCESS_ROLE);
  if (config.PROCESS_ROLE !== undefined && declaredRole === undefined) {
    throw new Error(`invalid PROCESS_ROLE '${config.PROCESS_ROLE}'`);
  }
  if (declaredRole !== undefined && declaredRole !== role) {
    throw new Error(
      `PROCESS_ROLE='${declaredRole}' does not match the declared process role '${role}'`,
    );
  }

  const base = failClosedProviders(log);
  const signingPem = resolvePem(config.STS_PRIVATE_KEY);
  const userSecret = config.USER_JWT_SECRET.trim();
  assertRoleKeySeparation(role, signingPem, userSecret);

  const publicKeys = parsePublicKeyMap(
    config.STS_PUBLIC_KEYS,
    config.STS_KEY_ID,
    resolvePem(config.STS_PUBLIC_KEY),
    signingPem,
  );

  const providers: FailClosedSecurityProviders = { ...base };

  // Concrete, role-scoped secret access. A worker cannot read gateway or
  // orchestrator bootstrap credentials; the STS can read the credentials it
  // must verify.
  providers.secrets = new EnvSecretProvider(env, secretNamesForRole(role));

  // Central authorization: OPA (embedded Rego engine by default, remote OPA
  // when OPA_URL is set). Every process enforces the same policy, and any
  // evaluation error fails closed to deny.
  providers.authz = createOpaAuthorizationProvider({
    log,
    audit: providers.audit,
    policyDir: config.OPA_POLICY_DIR,
    policyVersion: config.OPA_POLICY_VERSION,
    opaUrl: config.OPA_URL,
  });

  // The Docker sandbox is opt-in and validated here so a misconfigured
  // provider fails startup instead of silently falling back to local
  // execution. When unset, the fail-closed UnavailableSandboxProvider remains.
  if (config.SANDBOX_PROVIDER === "docker") {
    const sandboxConfig = dockerSandboxConfigFrom(config);
    if (!isDigestPinnedImage(sandboxConfig.image)) {
      log.warn(
        { image: sandboxConfig.image },
        "sandbox worker image is not digest-pinned; pin image@sha256:<digest> for reproducibility",
      );
    }
    providers.sandbox = new DockerSandboxProvider(
      sandboxConfig,
      new SpawnDockerRunner(sandboxConfig.binPath),
      log,
    );
  }

  // User authentication is built only in the gateway role. It uses HS256 with
  // a dedicated symmetric secret and can never verify a workload token.
  if (role === "api" && userSecret.length > 0) {
    providers.userAuth = new UserAuthService({
      secret: userSecret,
      issuer: config.USER_JWT_ISS,
      audience: config.USER_JWT_AUD,
      ttlSec: config.USER_TOKEN_TTL,
    });
  }

  if (publicKeys.size > 0) {
    const options = {
      issuer: config.STS_ISS,
      keyId: config.STS_KEY_ID,
      signingKeyPem: signingPem ?? "",
      publicKeys,
      workloadTtlSec: config.WORKLOAD_TOKEN_TTL,
      runTtlSec: config.RUN_TOKEN_TTL,
      childTtlSec: config.CHILD_TOKEN_TTL,
      allowedAlgorithms: ["RS256"],
    };
    if (role === "sts") {
      const service = new JwtTokenService(options);
      providers.authn = service;
      providers.tokenIssuer = service;
    } else {
      providers.authn = new JwtVerifier(options);
    }
  }

  return providers;
}
