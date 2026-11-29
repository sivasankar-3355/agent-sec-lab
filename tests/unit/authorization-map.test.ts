import { describe, expect, it } from "vitest";
import {
  ACTIONS_BY_AUDIENCE,
  ALLOWED_CHILD_AUDIENCES,
  INTERNAL_EXCHANGE_SCOPE,
  INTERNAL_MINT_SCOPE,
  RUN_ACTIONS,
  WORKLOAD_AUDIENCES,
  WORKLOAD_IDS,
  WORKLOAD_SCOPES,
  WORKLOAD_BOOTSTRAP_SECRETS,
} from "../../src/security/audience.js";
import { agentToolRegistry } from "../../src/agents/tools.js";

describe("final authorization mapping", () => {
  it("grants every run action to exactly one child audience (or the run starter)", () => {
    for (const action of RUN_ACTIONS) {
      const audiences = Object.entries(ACTIONS_BY_AUDIENCE)
        .filter(([, actions]) => actions.includes(action))
        .map(([audience]) => audience);
      if (action === "run.start") {
        // run.start is dispatched by the gateway to the orchestrator, not a
        // child exchange action.
        expect(audiences).toEqual([]);
      } else {
        expect(audiences).toHaveLength(1);
      }
    }
  });

  it("grants knowledge.index only to the knowledge workload", () => {
    expect(RUN_ACTIONS).toContain("knowledge.index");
    expect(ACTIONS_BY_AUDIENCE["a2a:knowledge"]).toContain("knowledge.index");
    expect(ACTIONS_BY_AUDIENCE["a2a:recon"]).not.toContain("knowledge.index");
    expect(ACTIONS_BY_AUDIENCE["a2a:report"]).not.toContain("knowledge.index");

    const tool = agentToolRegistry.get("knowledge.index");
    expect(tool.requiredAction).toBe("knowledge.index");
    expect(tool.allowedAgents).toEqual(["knowledge"]);
  });

  it("keeps child exchange limited to the three child audiences", () => {
    expect([...ALLOWED_CHILD_AUDIENCES].sort()).toEqual([
      "a2a:knowledge",
      "a2a:recon",
      "a2a:report",
    ]);
  });

  it("binds each workload to its own bootstrap credential and scope ceiling", () => {
    const secrets = WORKLOAD_IDS.map((workload) => WORKLOAD_BOOTSTRAP_SECRETS[workload]);
    expect(new Set(secrets).size).toBe(WORKLOAD_IDS.length);

    expect(WORKLOAD_SCOPES.gateway).toEqual([INTERNAL_MINT_SCOPE]);
    expect(WORKLOAD_SCOPES.orchestrator).toContain(INTERNAL_EXCHANGE_SCOPE);
    expect(WORKLOAD_SCOPES.orchestrator).not.toContain(INTERNAL_MINT_SCOPE);
    for (const worker of ["recon", "knowledge", "report"] as const) {
      expect(WORKLOAD_SCOPES[worker]).toEqual([]);
      expect(WORKLOAD_AUDIENCES[worker]).toEqual(["sts"]);
    }
  });

  it("maps every registered tool to an action a child workload could receive", () => {
    for (const tool of agentToolRegistry.list()) {
      expect(RUN_ACTIONS).toContain(tool.requiredAction);
      const audience = `a2a:${tool.allowedAgents[0]}`;
      expect(ACTIONS_BY_AUDIENCE[audience] ?? []).toContain(tool.requiredAction);
    }
  });
});
