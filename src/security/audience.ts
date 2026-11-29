import type { AgentKind } from "../a2a/schema.js";

/** The A2A audience name for a service (per-hop token recipient). */
export function a2aAudience(agent: AgentKind): string {
  return `a2a:${agent}`;
}

export const A2A_SCOPES: readonly string[] = [
  "a2a:tasks/send",
  "a2a:tasks/get",
  "a2a:tasks/cancel",
  "a2a:message/send",
];

export const INTERNAL_EXCHANGE_SCOPE = "internal:token-exchange";
export const INTERNAL_ISSUE_SCOPE = "internal:token-issue";
/** Gateway workload scope required to mint a run-bound token from the STS. */
export const INTERNAL_MINT_SCOPE = "internal:token-mint";
/** Audience of workload tokens intended for the internal STS. */
export const STS_WORKLOAD_AUDIENCE = "sts";

/** Domain operations granted on a run token. */
export const RUN_ACTIONS: readonly string[] = [
  "run.start",
  "recon.run",
  "knowledge.search",
  "knowledge.index",
  "report.generate",
];

/** Scopes granted to an authenticated user by default (Phase 1; no IdP yet). */
export const USER_SCOPES: readonly string[] = [
  "runs:create",
  "runs:read",
  "knowledge:read",
  "knowledge:write",
  "memory:search",
  "memory:read",
  "memory:insert",
  "memory:update",
  "memory:delete",
];

/** Which child audiences an orchestrator may exchange run credits for. */
export const ALLOWED_CHILD_AUDIENCES: readonly string[] = ["a2a:recon", "a2a:knowledge", "a2a:report"];

/** Domain actions a child audience may be granted. */
export const ACTIONS_BY_AUDIENCE: Record<string, readonly string[]> = {
  "a2a:recon": ["recon.run"],
  "a2a:knowledge": ["knowledge.search", "knowledge.index"],
  "a2a:report": ["report.generate"],
};

/**
 * Workloads that may authenticate to the STS with a workload-specific
 * bootstrap credential. The credential itself names the workload; the request
 * body can never choose it.
 */
export type WorkloadId = "gateway" | "orchestrator" | "recon" | "knowledge" | "report";

export const WORKLOAD_IDS: readonly WorkloadId[] = [
  "gateway",
  "orchestrator",
  "recon",
  "knowledge",
  "report",
];

/**
 * Scopes a workload may request from `/internal/token-issue`. This is a
 * code-owned ceiling: the STS rejects any scope not listed for the
 * authenticated workload. Workers receive no internal STS scopes because they
 * never call the STS.
 */
export const WORKLOAD_SCOPES: Record<WorkloadId, readonly string[]> = {
  gateway: [INTERNAL_MINT_SCOPE],
  orchestrator: [INTERNAL_EXCHANGE_SCOPE, ...A2A_SCOPES],
  recon: [],
  knowledge: [],
  report: [],
};

/** Audiences a workload token may be minted for. */
export const WORKLOAD_AUDIENCES: Record<WorkloadId, readonly string[]> = {
  gateway: [STS_WORKLOAD_AUDIENCE],
  orchestrator: [STS_WORKLOAD_AUDIENCE],
  recon: [STS_WORKLOAD_AUDIENCE],
  knowledge: [STS_WORKLOAD_AUDIENCE],
  report: [STS_WORKLOAD_AUDIENCE],
};

/**
 * One bootstrap credential per workload. A credential only authenticates its
 * own workload; presenting the gateway credential can never obtain an
 * orchestrator/recon/knowledge/report identity.
 */
export const WORKLOAD_BOOTSTRAP_SECRETS: Record<WorkloadId, string> = {
  gateway: "WORKLOAD_BOOTSTRAP_GATEWAY",
  orchestrator: "WORKLOAD_BOOTSTRAP_ORCHESTRATOR",
  recon: "WORKLOAD_BOOTSTRAP_RECON",
  knowledge: "WORKLOAD_BOOTSTRAP_KNOWLEDGE",
  report: "WORKLOAD_BOOTSTRAP_REPORT",
};

export function isWorkloadId(value: string): value is WorkloadId {
  return (WORKLOAD_IDS as readonly string[]).includes(value);
}

export const STS_EXCHANGE_PATH = "/api/v1/internal/token-exchange";
export const STS_ISSUE_PATH = "/api/v1/internal/token-issue";
export const STS_MINT_PATH = "/api/v1/internal/token-mint";
