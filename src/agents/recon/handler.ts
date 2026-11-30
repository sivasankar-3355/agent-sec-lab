import { AppError, PolicyViolationError, ValidationError } from "../../core/errors.js";
import { newId, stableHash } from "../../core/ids.js";
import type { WorkerContext, WorkerExecuteInput, WorkerExecutor } from "../base.js";
import { agentDeveloperPrompt, agentSystemPrompt } from "../prompts.js";
import { reconSnapshotTool } from "../tools.js";
import type { ToolOperation } from "../tool-operation.js";
import { toolActorOf } from "../tool-actor.js";
import {
  asDataText,
  assemblePrompt,
  auditPromptAssembly,
} from "../../security/prompt/index.js";
import { withDeadline } from "../../core/resilience/abort.js";
import type { SandboxFailure } from "../../security/protocols.js";
import { redactSecrets } from "../../security/tools/output.js";
import {
  HTTP_SNAPSHOT_MAX_RESPONSE_BYTES,
  HTTP_SNAPSHOT_MAX_TIMEOUT_MS,
} from "../../security/sandbox/contracts.js";

export const reconAcceptedKinds: readonly ["recon.run"] = ["recon.run"];

/**
 * Map an internal sandbox failure category to a fixed application error.
 * Worker-supplied text is never included: only these code-owned messages reach
 * the broker, the agent or a user.
 */
function sandboxFailureError(failure: SandboxFailure): AppError {
  switch (failure.kind) {
    case "policy_rejected":
      return new PolicyViolationError("recon sandbox step was rejected by policy");
    case "network_error":
      return new AppError("sandbox_network_error", "recon sandbox could not reach the target", 502);
    case "timeout":
      return new AppError("sandbox_timeout", "recon sandbox step timed out", 504);
    case "worker_error":
      return new AppError("sandbox_worker_error", "recon sandbox worker failed", 502);
    case "invalid_response":
      return new AppError(
        "sandbox_invalid_response",
        "recon sandbox returned an invalid response",
        502,
      );
    default:
      return new AppError("sandbox_execution_failed", "recon sandbox step failed", 502);
  }
}

function toolOutputText(output: unknown): string {
  if (typeof output === "string") return output;
  try {
    return JSON.stringify(output) ?? String(output);
  } catch {
    return String(output);
  }
}

/**
 * Code-owned recon business logic. Runs only after the Tool Broker has
 * authorized the call, validated the arguments and pinned the target. The only
 * external effect is `runtime.runStep`, whose local implementation delegates to
 * the configured SandboxProvider behind a pinned-target contract.
 */
export const reconSnapshotOperation: ToolOperation = async (ctx) => {
  const target = ctx.request.target;
  if (target === undefined) {
    throw new AppError("tool_target_denied", "recon snapshot requires a resolved target", 403);
  }
  if (ctx.request.signal.aborted) {
    throw new AppError("tool_cancelled", "recon execution was cancelled", 499);
  }

  const args = ctx.request.args as { target: string; rulesRef?: string };
  const rulesRef =
    typeof args.rulesRef === "string" && args.rulesRef.length > 0 ? args.rulesRef : undefined;
  const approvedTarget = target.canonical;

  const violations = await ctx.policy.evaluate(
    approvedTarget,
    "recon.snapshot",
    rulesRef === undefined ? [] : [rulesRef],
  );
  if (violations.length > 0) {
    throw new PolicyViolationError(violations.map((v) => `${v.rule}: ${v.reason}`).join("; "));
  }

  // The sandbox receives the pinned, canonical target envelope. It must
  // connect only to those addresses and must not follow redirects. The local
  // executor re-checks the envelope before dispatching it.
  //
  // The request carries only method/limits. Headers, proxy settings, Docker
  // options and pinned addresses are never supplied here: the worker derives
  // them from the trusted target envelope.
  const step = await ctx.runtime.runStep(
    {
      operation: "http.snapshot",
      request: {
        method: "GET",
        timeoutMs: Math.max(
          1,
          Math.min(HTTP_SNAPSHOT_MAX_TIMEOUT_MS, Math.floor(ctx.budget.remainingMs())),
        ),
        maxResponseBytes: HTTP_SNAPSHOT_MAX_RESPONSE_BYTES,
      },
      target,
      constraints: { maxRedirects: 0, allowPrivate: target.allowPrivate, pinAddresses: true },
    },
    { signal: ctx.request.signal },
  );
  if (step.kind !== "http_snapshot") {
    // The worker's reason is untrusted diagnostics and may contain sensitive
    // data. Keep it in the internal audit log only; the thrown error uses a
    // fixed safe code and message.
    await ctx.audit.emit({
      type: "sandbox.step_failed",
      ts: new Date().toISOString(),
      traceId: ctx.request.run.runId,
      runId: ctx.request.run.runId,
      taskId: ctx.request.actor.taskId,
      ...(ctx.request.actor.userId !== "" ? { principal: ctx.request.actor.userId } : {}),
      data: {
        tool: reconSnapshotTool.name,
        target: approvedTarget,
        kind: step.kind,
        reason: asDataText(redactSecrets(step.reason), 512),
      },
    });
    throw sandboxFailureError(step);
  }

  // The target and the sandbox response are untrusted data. They are rendered
  // inside an attributed UNTRUSTED_DATA envelope, never into instructions.
  const assembly = assemblePrompt({
    agent: "recon",
    system: agentSystemPrompt("recon"),
    developer: agentDeveloperPrompt("recon"),
    task: "Summarize the reconnaissance observations for the approved target.",
    untrusted: [
      { tier: "user-request", source: "run.scope.target", content: approvedTarget, maxChars: 2048 },
      {
        tier: "tool-output",
        source: `tool:${reconSnapshotTool.name}`,
        content: toolOutputText(step.response),
      },
    ],
  });
  void auditPromptAssembly(ctx.audit, assembly, {
    runId: ctx.request.run.runId,
    taskId: ctx.request.actor.taskId,
    ...(ctx.request.actor.userId !== "" ? { principal: ctx.request.actor.userId } : {}),
  });

  let note = "";
  // LLM reasoning is optional and budgeted. Exhausting the LLM budget (or an
  // unavailable/misconfigured model) degrades to the deterministic sandbox
  // observation instead of failing the recon task.
  if (await ctx.budget.consumeLlm()) {
    try {
      const completion = await withDeadline(
        (signal) =>
          ctx.model.complete(assembly.prompt, assembly.context, {
            signal,
            timeoutMs: ctx.budget.llmTimeoutMs,
          }),
        {
          timeoutMs: Math.min(ctx.budget.llmTimeoutMs, Math.max(1, ctx.budget.remainingMs())),
          signal: ctx.request.signal,
          label: "recon.llm",
        },
      );
      // Model output is also untrusted: normalize it before persistence so it
      // cannot smuggle prompt-boundary or chat-template tokens into reports.
      note = asDataText(completion.text, 2000);
    } catch {
      // model control not wired/timed out/cancelled; reasoning is optional
    }
  }

  if (ctx.request.signal.aborted) {
    throw new AppError("tool_cancelled", "recon execution was cancelled", 499);
  }

  const hash = stableHash(`recon:${approvedTarget}:${note}`);
  const existing = await ctx.repos.findings.getByHash(hash);
  const findingId = existing?.findingId ?? newId();
  if (!existing) {
    await ctx.repos.findings.create({
      findingId,
      runId: ctx.request.run.runId,
      taskId: ctx.request.actor.taskId,
      agent: "recon",
      severity: "medium",
      title: `recon snapshot of ${approvedTarget}`,
      description: note.length > 0 ? note : `recon snapshot completed for ${approvedTarget}`,
      // Provenance only; the raw sandbox output is not persisted here.
      evidence: {
        tool: reconSnapshotTool.name,
        trust: "untrusted",
        authoritative: false,
        target: approvedTarget,
      },
      refs: [`tool:${reconSnapshotTool.name}`],
      tags: ["recon"],
      status: "open",
      hash,
    });
  }

  return { findings: [findingId] };
};

export class ReconExecutor implements WorkerExecutor {
  async execute(ctx: WorkerContext, task: WorkerExecuteInput): Promise<Record<string, unknown>> {
    if (typeof task.input.target !== "string" || task.input.target.trim().length === 0) {
      throw new ValidationError("recon target is required");
    }
    const actor = toolActorOf("recon", task);

    // The Tool Broker is the only execution path. The code-owned operation is
    // selected from the sealed catalog; this executor cannot supply a handler.
    const result = await ctx.tools.execute(
      actor,
      {
        name: reconSnapshotTool.name,
        args: {
          target: task.input.target,
          ...(typeof task.input.rulesRef === "string" && task.input.rulesRef.length > 0
            ? { rulesRef: task.input.rulesRef }
            : {}),
        },
      },
      { ...(task.signal !== undefined ? { signal: task.signal } : {}) },
    );

    return result.data as Record<string, unknown>;
  }
}
