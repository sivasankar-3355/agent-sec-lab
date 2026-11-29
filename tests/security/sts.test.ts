import request from "supertest";
import { describe, expect, it } from "vitest";
import { createSTSApp } from "../../src/sts/app.js";
import { createLogger } from "../../src/core/logger.js";
import { encodeJwt } from "../../src/security/jwt.js";
import { FakeRepositories, TestSecretProvider, makeTestIdentity, testSecurity } from "../helpers/testkit.js";
import {
  A2A_SCOPES,
  INTERNAL_EXCHANGE_SCOPE,
  INTERNAL_MINT_SCOPE,
  RUN_ACTIONS,
  WORKLOAD_BOOTSTRAP_SECRETS,
} from "../../src/security/audience.js";
import type { FailClosedSecurityProviders } from "../../src/security/defaults.js";

const log = createLogger("silent", false);
const identity = makeTestIdentity();

function stsApp(overrides: Partial<FailClosedSecurityProviders> = {}) {
  const security = testSecurity(log, { authn: identity.verifier, tokenIssuer: identity.issuer, ...overrides });
  const repos = new FakeRepositories();
  return { app: createSTSApp({ log, security, stores: {}, repos }), repos };
}

async function mintRunToken(runId: string) {
  return identity.issuer.mintRunToken({
    userId: "user:alice",
    runId,
    targets: ["good.test"],
    actions: [...RUN_ACTIONS],
    correlationId: "cid",
  });
}

function gatewayWorkload(scopes: readonly string[] = [INTERNAL_MINT_SCOPE]): Promise<string> {
  return identity.workloadToken("gateway", scopes);
}

async function createRun(repos: FakeRepositories, targets: string[] = ["good.test"], userId = "user:alice") {
  return repos.runs.create({ name: "r", scope: { targets }, ...(userId.length > 0 ? { userId } : {}) });
}

describe("STS token-mint (gateway -> run-bound workload token)", () => {
  it("mints a run token derived from the trusted run record", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos, ["good.test", "other.test"]);
    const workloadToken = await gatewayWorkload();

    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runId: run.runId, targets: ["other.test", "good.test"], actions: [...RUN_ACTIONS], correlationId: "cid-1" });
    expect(res.status).toBe(200);
    const token = res.body.token as string;
    const verdict = await identity.verifier.verifyToken(token, { audience: "a2a:orchestrator" });
    expect(verdict.valid).toBe(true);
    const ctx = verdict.context;
    expect(ctx?.userId).toBe("user:alice");
    expect(ctx?.runId).toBe(run.runId);
    expect(ctx?.caller).toBe("workload:gateway");
    expect(ctx?.scopeTargets).toEqual(["good.test", "other.test"]);
    expect(ctx?.permittedActions).toEqual([...RUN_ACTIONS]);
  });

  it("rejects a workload token without the token-mint scope", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const weak = await identity.workloadToken("gateway", ["a2a:tasks/send"]);
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${weak}`)
      .send({ runId: run.runId, targets: ["good.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(403);
  });

  it("rejects an invalid gateway workload identity (non-gateway caller)", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const orchestratorToken = await identity.workloadToken("orchestrator", [INTERNAL_MINT_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${orchestratorToken}`)
      .send({ runId: run.runId, targets: ["good.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(403);
  });

  it("rejects an unauthenticated mint request", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .send({ runId: run.runId, targets: ["good.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(401);
  });

  it("rejects targets that do not match the run's approved scope (no permission expansion)", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos, ["good.test"]);
    const workloadToken = await gatewayWorkload();
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runId: run.runId, targets: ["evil.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(403);
  });

  it("rejects actions beyond the allowed run grant", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const workloadToken = await gatewayWorkload();
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runId: run.runId, targets: ["good.test"], actions: ["sudo.run"], correlationId: "c" });
    expect(res.status).toBe(403);
  });

  it("rejects mint for an unknown run", async () => {
    const { app } = stsApp();
    const workloadToken = await gatewayWorkload();
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runId: "0195aabb-ccdd-eeff-0011-223344556677", targets: ["good.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(404);
  });

  it("rejects mint for a run that is not bound to an authenticated user", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos, ["good.test"], "");
    const workloadToken = await gatewayWorkload();
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runId: run.runId, targets: ["good.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(403);
  });

  it("rejects mint for a failed run", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    await repos.runs.setState(run.runId, "FAILED");
    const workloadToken = await gatewayWorkload();
    const res = await request(app)
      .post("/api/v1/internal/token-mint")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runId: run.runId, targets: ["good.test"], actions: ["recon.run"], correlationId: "c" });
    expect(res.status).toBe(403);
  });
});

describe("STS token-exchange (orchestrator delegation)", () => {
  it("issues a recon-scoped child token for a legit orchestrator", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const runToken = await mintRunToken(run.runId);
    const workloadToken = await identity.workloadToken("orchestrator", [INTERNAL_EXCHANGE_SCOPE, ...A2A_SCOPES]);

    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runToken, audience: "a2a:recon", actions: ["recon.run"] });
    expect(res.status).toBe(200);
    const child = res.body.token as string;
    const verdict = await identity.verifier.verifyToken(child, { audience: "a2a:recon" });
    expect(verdict.valid).toBe(true);
    expect(verdict.context?.userId).toBe("user:alice");
    expect(verdict.context?.caller).toBe("workload:orchestrator");
    expect(verdict.context?.permittedActions).toEqual(["recon.run"]);
    expect(verdict.context?.scopeTargets).toEqual(["good.test"]);
  });

  it("rejects a workload token without the exchange scope", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const runToken = await mintRunToken(run.runId);
    const weak = await identity.workloadToken("orchestrator", ["a2a:tasks/send"]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${weak}`)
      .send({ runToken, audience: "a2a:recon", actions: ["recon.run"] });
    expect(res.status).toBe(403);
  });

  it("rejects a non-orchestrator workload presenting a run token", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const runToken = await mintRunToken(run.runId);
    const reportWorkload = await identity.workloadToken("report", [INTERNAL_EXCHANGE_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${reportWorkload}`)
      .send({ runToken, audience: "a2a:recon", actions: ["recon.run"] });
    expect(res.status).toBe(403);
  });

  it("rejects actions beyond the audience's allowed set", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    const runToken = await mintRunToken(run.runId);
    const workloadToken = await identity.workloadToken("orchestrator", [INTERNAL_EXCHANGE_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runToken, audience: "a2a:recon", actions: ["report.generate"] });
    expect(res.status).toBe(403);
  });

  it("rejects child actions outside the run token grant (no privilege widening)", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    // A narrowed run grant: only recon.run was approved for this run.
    const runToken = await identity.issuer.mintRunToken({
      userId: "user:alice",
      runId: run.runId,
      targets: ["good.test"],
      actions: ["recon.run"],
      correlationId: "cid",
    });
    const workloadToken = await identity.workloadToken("orchestrator", [INTERNAL_EXCHANGE_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runToken, audience: "a2a:report", actions: ["report.generate"] });
    expect(res.status).toBe(403);
  });

  it("rejects exchange for an unknown run", async () => {
    const { app } = stsApp();
    const runToken = await mintRunToken("0195aabb-ccdd-eeff-0011-223344556677");
    const workloadToken = await identity.workloadToken("orchestrator", [INTERNAL_EXCHANGE_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runToken, audience: "a2a:recon", actions: ["recon.run"] });
    expect(res.status).toBe(404);
  });

  it("rejects exchange for a failed run", async () => {
    const { app, repos } = stsApp();
    const run = await createRun(repos);
    await repos.runs.setState(run.runId, "FAILED");
    const runToken = await mintRunToken(run.runId);
    const workloadToken = await identity.workloadToken("orchestrator", [INTERNAL_EXCHANGE_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runToken, audience: "a2a:recon", actions: ["recon.run"] });
    expect(res.status).toBe(403);
  });

  it("rejects an expired run token", async () => {
    const { app } = stsApp();
    const now = Math.floor(Date.now() / 1000);
    const expired = encodeJwt(
      {
        kind: "run",
        sub: "user:alice",
        actor: "workload:gateway",
        aud: ["a2a:orchestrator"],
        reg: { runId: newId(), targets: ["good.test"], actions: ["recon.run"], correlationId: "c" },
        scopes: [...A2A_SCOPES],
        iss: "agent-sec-lab-test",
        iat: now - 120,
        exp: now - 60,
        jti: "expired-jti",
      },
      identity.privateKey,
      "test-key",
    );
    const workloadToken = await identity.workloadToken("orchestrator", [INTERNAL_EXCHANGE_SCOPE]);
    const res = await request(app)
      .post("/api/v1/internal/token-exchange")
      .set("Authorization", `Bearer ${workloadToken}`)
      .send({ runToken: expired, audience: "a2a:recon", actions: ["recon.run"] });
    expect(res.status).toBe(403);
  });
});

describe("STS token-issue (workload-specific bootstrap)", () => {
  function bootstrapSecrets(): TestSecretProvider {
    return new TestSecretProvider({
      [WORKLOAD_BOOTSTRAP_SECRETS.gateway]: "gateway-secret-1",
      [WORKLOAD_BOOTSTRAP_SECRETS.orchestrator]: "orchestrator-secret-1",
    });
  }

  it("issues the orchestrator identity when the orchestrator credential is presented", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "orchestrator-secret-1")
      .send({ scopes: [INTERNAL_EXCHANGE_SCOPE, ...A2A_SCOPES] });
    expect(res.status).toBe(200);
    const token = res.body.token as string;
    const verdict = await identity.verifier.verifyToken(token);
    expect(verdict.valid).toBe(true);
    expect(verdict.principal).toBe("workload:orchestrator");
    expect(verdict.context?.caller).toBe("workload:orchestrator");
    expect(verdict.context?.scopes).toContain(INTERNAL_EXCHANGE_SCOPE);
    expect(verdict.context?.audience).toEqual(["sts"]);
  });

  it("issues only the gateway identity from the gateway credential", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "gateway-secret-1")
      .send({ scopes: [INTERNAL_MINT_SCOPE] });
    expect(res.status).toBe(200);
    const verdict = await identity.verifier.verifyToken(res.body.token as string);
    expect(verdict.context?.caller).toBe("workload:gateway");
    expect(verdict.context?.scopes).toEqual([INTERNAL_MINT_SCOPE]);
  });

  it("never lets the gateway credential obtain an orchestrator identity", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "gateway-secret-1")
      .send({ scopes: [INTERNAL_EXCHANGE_SCOPE, ...A2A_SCOPES] });
    expect(res.status).toBe(403);
  });

  it("rejects scopes outside the authenticated workload's ceiling", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "gateway-secret-1")
      .send({ scopes: [INTERNAL_EXCHANGE_SCOPE] });
    expect(res.status).toBe(403);
  });

  it("rejects an audience outside the authenticated workload's allowed set", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "gateway-secret-1")
      .send({ scopes: [INTERNAL_MINT_SCOPE], audiences: ["a2a:recon"] });
    expect(res.status).toBe(403);
  });

  it("accepts an explicit allowed audience", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "gateway-secret-1")
      .send({ scopes: [INTERNAL_MINT_SCOPE], audiences: ["sts"] });
    expect(res.status).toBe(200);
    const verdict = await identity.verifier.verifyToken(res.body.token as string);
    expect(verdict.context?.audience).toEqual(["sts"]);
  });

  it("rejects an argument that tries to select another workload", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "gateway-secret-1")
      .send({ workload: "orchestrator", scopes: [INTERNAL_MINT_SCOPE] });
    expect(res.status).toBe(422);
  });

  it("fails closed when two workloads share the same bootstrap credential", async () => {
    const { app } = stsApp({
      secrets: new TestSecretProvider({
        [WORKLOAD_BOOTSTRAP_SECRETS.gateway]: "shared-secret",
        [WORKLOAD_BOOTSTRAP_SECRETS.orchestrator]: "shared-secret",
      }),
    });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "shared-secret")
      .send({ scopes: [] });
    expect(res.status).toBe(500);
  });

  it("rejects an invalid bootstrap secret", async () => {
    const { app } = stsApp({ secrets: bootstrapSecrets() });
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "wrong-secret")
      .send({ scopes: [] });
    expect(res.status).toBe(401);
  });

  it("fails closed when no bootstrap credential is available", async () => {
    const { app } = stsApp();
    const res = await request(app)
      .post("/api/v1/internal/token-issue")
      .set("x-bootstrap", "anything")
      .send({ scopes: [] });
    expect(res.status).toBe(401);
  });
});

function newId(): string {
  return "0195aabb-ccdd-eeff-0011-223344556677";
}
