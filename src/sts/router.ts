import { createHash, timingSafeEqual } from "node:crypto";
import { Router } from "express";
import { z } from "zod";
import type { Logger } from "pino";
import { AppError, UnauthenticatedError } from "../core/errors.js";
import type { Repositories } from "../db/repositories/build.js";
import type { AuthTokenProvider, SecretProvider, TokenIssuer } from "../security/protocols.js";
import {
  A2A_SCOPES,
  ACTIONS_BY_AUDIENCE,
  ALLOWED_CHILD_AUDIENCES,
  INTERNAL_EXCHANGE_SCOPE,
  INTERNAL_MINT_SCOPE,
  RUN_ACTIONS,
  STS_WORKLOAD_AUDIENCE,
  WORKLOAD_AUDIENCES,
  WORKLOAD_BOOTSTRAP_SECRETS,
  WORKLOAD_IDS,
  WORKLOAD_SCOPES,
  type WorkloadId,
} from "../security/audience.js";

export interface STSDeps {
  log: Logger;
  authn: AuthTokenProvider;
  tokenIssuer?: TokenIssuer;
  secrets?: SecretProvider;
  repos: Repositories;
}

const exchangeSchema = z
  .object({
    runToken: z.string().trim().min(1).max(8192),
    audience: z.enum(["a2a:recon", "a2a:knowledge", "a2a:report"]),
    actions: z.array(z.string().trim().min(1).max(128)).min(1),
  })
  .strict();

const mintSchema = z
  .object({
    runId: z.string().uuid(),
    targets: z.array(z.string().trim().min(1).max(2048)).min(1),
    actions: z.array(z.string().trim().min(1).max(128)).min(1),
    correlationId: z.string().trim().min(1).max(256),
  })
  .strict();

/**
 * The workload identity is never accepted from the body. It is derived from
 * the bootstrap credential that authenticated the caller.
 */
const issueSchema = z
  .object({
    scopes: z.array(z.string().trim().min(1).max(128)).max(32).default([]),
    audiences: z.array(z.string().trim().min(1).max(128)).max(8).optional(),
  })
  .strict();

function readBearer(header: string | undefined): string {
  return header?.startsWith("Bearer ") ? header.slice("Bearer ".length).trim() : "";
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  const sortedA = [...a].sort();
  const sortedB = [...b].sort();
  return sortedA.every((value, index) => value === sortedB[index]);
}

/** Constant-time comparison that does not reveal credential length. */
function secretEquals(presented: string, expected: string): boolean {
  const a = createHash("sha256").update(presented, "utf8").digest();
  const b = createHash("sha256").update(expected, "utf8").digest();
  return timingSafeEqual(a, b);
}

function isTerminal(state: string): boolean {
  return state === "FAILED" || state === "CANCELLED" || state === "COMPLETED";
}

export function createSTSRouter(deps: STSDeps): Router {
  const router = Router();

  const requireWorkload = async (authorization: string | undefined, scope: string, caller: string) => {
    const token = readBearer(authorization);
    const verdict = await deps.authn.verifyToken(token);
    if (!verdict.valid || verdict.context === undefined) {
      throw new UnauthenticatedError(verdict.reason ?? "missing or invalid workload token");
    }
    const ctx = verdict.context;
    if (!ctx.audience.includes(STS_WORKLOAD_AUDIENCE)) {
      throw new AppError("forbidden", "workload token was not issued for the STS", 403);
    }
    if (!ctx.scopes.includes(scope)) {
      throw new AppError("forbidden", `workload token lacks '${scope}' scope`, 403);
    }
    if (ctx.caller !== caller || ctx.userId !== "") {
      throw new AppError("forbidden", `only the '${caller}' workload may call this endpoint`, 403);
    }
    return ctx;
  };

  /**
   * Match a presented bootstrap credential to exactly one workload. The secret
   * itself is the workload identity; no request field can change it.
   */
  const authenticateBootstrap = async (
    presented: string | undefined,
  ): Promise<WorkloadId> => {
    if (deps.secrets === undefined) {
      throw new AppError("internal_error", "secret provider is not configured", 500);
    }
    if (presented === undefined || presented.length === 0) {
      throw new UnauthenticatedError("missing workload bootstrap credential");
    }

    let matched: WorkloadId | undefined;
    for (const workload of WORKLOAD_IDS) {
      let expected: string;
      try {
        expected = (await deps.secrets.get(WORKLOAD_BOOTSTRAP_SECRETS[workload])).value;
      } catch {
        // A workload without a configured credential can never authenticate.
        continue;
      }
      // Evaluate every configured credential so timing does not disclose which
      // workload matched.
      if (secretEquals(presented, expected)) {
        if (matched !== undefined && matched !== workload) {
          // Two workloads configured with the same credential are ambiguous.
          // Fail closed instead of silently choosing one identity.
          throw new AppError(
            "internal_error",
            "ambiguous workload bootstrap credential configuration",
            500,
          );
        }
        matched = workload;
      }
    }
    if (matched === undefined) {
      throw new UnauthenticatedError("invalid workload bootstrap credential");
    }
    return matched;
  };

  // Gateway workload -> mint a run-bound token from the trusted run record.
  router.post("/internal/token-mint", async (req, res) => {
    await requireWorkload(req.headers.authorization, INTERNAL_MINT_SCOPE, "workload:gateway");
    const parsed = mintSchema.safeParse(req.body);
    if (!parsed.success) {
      throw new AppError("validation_error", "invalid token-mint request", 422);
    }
    if (deps.tokenIssuer === undefined) {
      throw new AppError("internal_error", "token issuer is not configured", 500);
    }

    const run = await deps.repos.runs.get(parsed.data.runId);
    if (!run) throw new AppError("not_found", "run not found", 404);
    if (isTerminal(run.state)) {
      throw new AppError("forbidden", `run '${run.runId}' is ${run.state}; cannot mint a token`, 403);
    }
    if (run.userId === undefined || run.userId.length === 0) {
      throw new AppError("forbidden", "run is not bound to an authenticated user", 403);
    }

    // The STS independently derives the grant from the trusted run record.
    // The gateway may ask for a subset of the fixed action set, but it cannot
    // widen targets, tenant, user or actions. Targets must match the approved
    // run scope exactly.
    if (!sameSet(parsed.data.targets, [...run.scope.targets])) {
      throw new AppError("forbidden", "requested targets do not match the run's approved scope", 403);
    }
    if (parsed.data.actions.some((action) => !RUN_ACTIONS.includes(action))) {
      throw new AppError("forbidden", "requested actions exceed the allowed run grant", 403);
    }

    const token = await deps.tokenIssuer.mintRunToken({
      userId: run.userId,
      ...(run.tenantId !== undefined ? { tenantId: run.tenantId } : {}),
      runId: run.runId,
      // Canonical trusted targets, not the request spelling/order.
      targets: [...run.scope.targets],
      actions: [...parsed.data.actions],
      correlationId: parsed.data.correlationId,
      scopes: [...A2A_SCOPES],
    });
    deps.log.info({ runId: run.runId, actions: parsed.data.actions.length }, "run token minted");
    res.status(200).json({ token });
  });

  // Orchestrator workload -> per-hop child token (delegation).
  router.post("/internal/token-exchange", async (req, res) => {
    await requireWorkload(req.headers.authorization, INTERNAL_EXCHANGE_SCOPE, "workload:orchestrator");

    const parsed = exchangeSchema.safeParse(req.body);
    if (!parsed.success) {
      throw new AppError("validation_error", "invalid token-exchange request", 422);
    }
    const { runToken, audience, actions } = parsed.data;
    if (!ALLOWED_CHILD_AUDIENCES.includes(audience)) {
      throw new AppError("forbidden", `audience '${audience}' is not exchangeable`, 403);
    }
    const allowed = ACTIONS_BY_AUDIENCE[audience] ?? [];
    if (actions.some((action) => !allowed.includes(action))) {
      throw new AppError("forbidden", `actions for '${audience}' exceed the allowed set`, 403);
    }

    const runVerdict = await deps.authn.verifyToken(runToken, { audience: "a2a:orchestrator" });
    if (!runVerdict.valid || runVerdict.context === undefined || runVerdict.context.runId === "") {
      throw new AppError("forbidden", "invalid run token presented for exchange", 403);
    }
    const context = runVerdict.context;
    // A run token must be gateway-minted. A child token or any other workload
    // token can never be escalated back into a run grant.
    if (context.caller !== "workload:gateway") {
      throw new AppError("forbidden", "run token was not issued to the gateway", 403);
    }
    const grantedActions = context.permittedActions;
    if (grantedActions.some((action) => !RUN_ACTIONS.includes(action))) {
      throw new AppError("forbidden", "run token carries actions beyond the run grant", 403);
    }
    if (actions.some((action) => !grantedActions.includes(action))) {
      throw new AppError("forbidden", "requested child actions exceed the run token grant", 403);
    }

    const run = await deps.repos.runs.get(context.runId);
    if (!run) throw new AppError("not_found", "run not found", 404);
    if (isTerminal(run.state)) {
      throw new AppError("forbidden", `run '${run.runId}' is ${run.state}; cannot exchange tokens`, 403);
    }

    // Independently re-bind the signed run grant to the trusted run record.
    // The STS never trusts a gateway-provided tenant/user/target/action claim.
    if (run.userId === undefined || run.userId !== context.userId) {
      throw new AppError("forbidden", "run token user does not match the trusted run record", 403);
    }
    if ((run.tenantId ?? "") !== (context.tenantId ?? "")) {
      throw new AppError("forbidden", "run token tenant does not match the trusted run record", 403);
    }
    if (!sameSet([...run.scope.targets], [...context.scopeTargets])) {
      throw new AppError("forbidden", "run token targets do not match the trusted run record", 403);
    }
    if (actions.some((action) => !RUN_ACTIONS.includes(action))) {
      throw new AppError("forbidden", "requested child actions exceed the run grant", 403);
    }

    if (deps.tokenIssuer === undefined) {
      throw new AppError("internal_error", "token issuer is not configured", 500);
    }
    const child = await deps.tokenIssuer.exchangeRunToken(runToken, {
      audience,
      actions,
      actor: "workload:orchestrator",
    });
    deps.log.info({ runId: run.runId, audience, actions: actions.length }, "child token exchanged");
    res.status(200).json({ token: child });
  });

  // Workload-specific bootstrap -> that workload's short-lived workload token.
  router.post("/internal/token-issue", async (req, res) => {
    const parsed = issueSchema.safeParse(req.body);
    if (!parsed.success) {
      throw new AppError("validation_error", "invalid token-issue request", 422);
    }
    if (deps.tokenIssuer === undefined || deps.secrets === undefined) {
      throw new AppError("internal_error", "token issuer is not configured", 500);
    }

    const bootstrapHeader = req.headers["x-bootstrap"];
    const workload = await authenticateBootstrap(
      typeof bootstrapHeader === "string" ? bootstrapHeader : undefined,
    );

    const allowedScopes = WORKLOAD_SCOPES[workload];
    if (parsed.data.scopes.some((scope) => !allowedScopes.includes(scope))) {
      throw new AppError(
        "forbidden",
        `requested scopes are not permitted for workload '${workload}'`,
        403,
      );
    }

    const allowedAudiences = WORKLOAD_AUDIENCES[workload];
    const audiences = parsed.data.audiences ?? [...allowedAudiences];
    if (
      audiences.length === 0 ||
      audiences.some((audience) => !allowedAudiences.includes(audience))
    ) {
      throw new AppError(
        "forbidden",
        `requested audiences are not permitted for workload '${workload}'`,
        403,
      );
    }

    const token = await deps.tokenIssuer.mintWorkloadToken(workload, parsed.data.scopes, audiences);
    deps.log.info({ workload, scopes: parsed.data.scopes.length }, "workload token issued");
    res.status(200).json({ token });
  });

  return router;
}
