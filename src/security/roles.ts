/**
 * Process roles used to enforce signing-key and secret separation at boot.
 *
 * The role is declared by the process entrypoint (code), not inferred from
 * whatever happens to be present in the environment. `PROCESS_ROLE` may also
 * be set explicitly; a mismatch between the declared role and the environment
 * fails startup.
 */
export type ProcessRole = "api" | "orchestrator" | "sts" | "worker";

export const PROCESS_ROLES: readonly ProcessRole[] = ["api", "orchestrator", "sts", "worker"];

export function parseProcessRole(value: string | undefined): ProcessRole | undefined {
  if (value === undefined || value.trim().length === 0) return undefined;
  const normalized = value.trim().toLowerCase();
  return (PROCESS_ROLES as readonly string[]).includes(normalized)
    ? (normalized as ProcessRole)
    : undefined;
}
