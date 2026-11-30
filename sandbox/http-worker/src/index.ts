import type { SandboxResult } from "../../../src/security/protocols.js";
import { redactSecrets } from "../../../src/security/tools/output.js";
import { handleWorkerInput } from "./handler.js";
import { NodeHttpTransport, parseWorkerEgressConfig } from "./http-client.js";

/**
 * Process entry point for the standalone HTTP snapshot worker.
 *
 * Protocol: exactly one JSON execution request on stdin, exactly one JSON
 * `SandboxResult` on stdout. All diagnostics go to stderr. The worker is
 * short-lived and reads no configuration, arguments or environment secrets.
 *
 * Exit codes: 0 when a structured result was produced (including a failure
 * result), 1 when the result could not be written.
 */

/** The step document is small; anything larger is rejected before parsing. */
const MAX_INPUT_BYTES = 64 * 1024;

interface StdinRead {
  text: string;
  exceeded: boolean;
}

function readStdin(): Promise<StdinRead> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let bytes = 0;
    let settled = false;

    const settle = (value: StdinRead): void => {
      if (settled) return;
      settled = true;
      resolve(value);
    };

    process.stdin.on("data", (chunk: Buffer) => {
      if (settled) return;
      bytes += chunk.length;
      if (bytes > MAX_INPUT_BYTES) {
        settle({ text: "", exceeded: true });
        process.stdin.destroy();
        return;
      }
      chunks.push(chunk);
    });
    process.stdin.on("end", () => {
      settle({ text: Buffer.concat(chunks).toString("utf8"), exceeded: false });
    });
    process.stdin.on("error", (error) => {
      if (settled) return;
      settled = true;
      reject(error);
    });
  });
}

// A closed stdout (parent gone) must not surface as an uncaught exception;
// there is no channel left to report the failure on.
process.stdout.on("error", () => {
  process.exitCode = 1;
});

async function emit(result: SandboxResult): Promise<void> {
  const payload = `${JSON.stringify(result)}\n`;
  await new Promise<void>((resolve) => {
    process.stdout.write(payload, () => resolve());
  });
}

async function main(): Promise<void> {
  const input = await readStdin();
  if (input.exceeded) {
    await emit({ kind: "policy_rejected", reason: "worker input exceeds the size limit" });
    return;
  }

  // Fail closed without a trusted proxy configuration. HTTP_PROXY, HTTPS_PROXY
  // and NO_PROXY are deliberately not consulted: only the provider-injected
  // SANDBOX_EGRESS_* variables select the proxy.
  const egress = parseWorkerEgressConfig(process.env);
  if (!egress.ok) {
    process.stderr.write(
      `http-snapshot-worker: egress configuration rejected: ${egress.reason}\n`,
    );
    await emit({ kind: "worker_error", reason: "sandbox worker egress is not configured" });
    return;
  }

  await emit(
    await handleWorkerInput(input.text, { transport: new NodeHttpTransport(egress.config) }),
  );
}

void main().catch(async (error: unknown) => {
  const detail = error instanceof Error ? error.message : "unknown error";
  process.stderr.write(`http-snapshot-worker: fatal: ${redactSecrets(detail).slice(0, 512)}\n`);
  await emit({ kind: "worker_error", reason: "sandbox worker failed" });
  process.exitCode = 1;
});
