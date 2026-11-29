import { NotConfiguredError } from "../core/errors.js";
import {
  WORKLOAD_BOOTSTRAP_SECRETS,
  WORKLOAD_IDS,
  type WorkloadId,
} from "./audience.js";
import type { Secret, SecretProvider } from "./protocols.js";
import type { ProcessRole } from "./roles.js";

/** All per-workload bootstrap secret names (STS-side view). */
export function allBootstrapSecretNames(): readonly string[] {
  return WORKLOAD_IDS.map((workload) => WORKLOAD_BOOTSTRAP_SECRETS[workload]);
}

/**
 * Which secrets a process role may read.
 *
 * - STS needs every workload credential so it can authenticate each caller.
 * - The API gateway only needs its own credential.
 * - The orchestrator only needs its own credential.
 * - Workers never call the STS and get no bootstrap credentials.
 */
export function secretNamesForRole(role: ProcessRole): readonly string[] {
  switch (role) {
    case "sts":
      return allBootstrapSecretNames();
    case "api":
      return [WORKLOAD_BOOTSTRAP_SECRETS.gateway];
    case "orchestrator":
      return [WORKLOAD_BOOTSTRAP_SECRETS.orchestrator];
    case "worker":
      return [];
  }
}

export function bootstrapSecretName(workload: WorkloadId): string {
  return WORKLOAD_BOOTSTRAP_SECRETS[workload];
}

/**
 * Concrete secret provider for local development and single-process
 * deployments. It reads only the names explicitly allowed for the current
 * process role; anything else fails closed.
 *
 * This is deliberately a narrow adapter: production secret management
 * (Vault/KMS/Secrets Manager) can replace it behind the existing
 * `SecretProvider` interface without changing STS authentication.
 */
export class EnvSecretProvider implements SecretProvider {
  private readonly allowed: ReadonlySet<string>;

  constructor(
    private readonly source: NodeJS.ProcessEnv,
    allowedNames: readonly string[],
  ) {
    this.allowed = new Set(allowedNames);
  }

  async get(name: string): Promise<Secret> {
    if (!this.allowed.has(name)) {
      throw new NotConfiguredError(`secret '${name}' is not available to this process role`);
    }
    const value = this.source[name];
    if (typeof value !== "string" || value.trim().length === 0) {
      throw new NotConfiguredError(`required secret '${name}' is not configured`);
    }
    // Never log or transform the value; callers receive it only for the
    // specific authentication step they need.
    return { name, value };
  }
}

/** Validate required secrets at startup. Missing secrets fail the process. */
export async function requireSecrets(
  provider: SecretProvider,
  names: readonly string[],
): Promise<void> {
  for (const name of names) {
    try {
      await provider.get(name);
    } catch (err) {
      throw new NotConfiguredError(
        `required secret '${name}' is unavailable: ${err instanceof Error ? err.message : "unknown error"}`,
      );
    }
  }
}
