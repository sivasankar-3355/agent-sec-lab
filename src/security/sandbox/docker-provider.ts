import { randomUUID } from "node:crypto";
import { spawn } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import type { Logger } from "pino";
import type { Config } from "../../core/config.js";
import { NotConfiguredError } from "../../core/errors.js";
import { CancelledError } from "../../core/resilience/errors.js";
import type {
  SandboxProvider,
  SandboxResult,
  SandboxRunOptions,
  SandboxStep,
} from "../protocols.js";
import { parseSandboxResult, sandboxStepSchema } from "./contracts.js";
import { mintEgressGrant, normalizeEgressHost } from "./egress-auth.js";
import { loadAppArmorProfile, type LoadedAppArmorProfile } from "./apparmor-profile.js";
import { loadSeccompProfile, type LoadedSeccompProfile } from "./seccomp-profile.js";
import { redactSecrets } from "../tools/output.js";

/**
 * Docker-backed SandboxProvider.
 *
 * The provider is the only component that talks to Docker. It starts a
 * short-lived, network-isolated worker container per execution, sends the
 * validated step on stdin, reads one JSON result from stdout, and always
 * removes the container. Worker containers never receive the Docker socket,
 * application secrets, or access to the egress network.
 *
 * The Docker CLI is invoked with a code-owned argument vector (no shell, no
 * string interpolation). The CLI is a thin client for the local Docker Engine
 * API; only this trusted process is allowed to call it.
 */

const IMAGE_PATTERN = /^[A-Za-z0-9][A-Za-z0-9._/:@-]{0,254}$/;
const NETWORK_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,62}$/;
const CONTAINER_NAME_PREFIX = "agentslab-sandbox-";
const CONTAINER_ID_PATTERN = /^[a-f0-9]{12,64}$/;
const IMAGE_CHECK_TTL_MS = 60_000;

export interface DockerSandboxProviderConfig {
  /** Pinned worker image reference from trusted configuration. */
  image: string;
  /** Internal Docker network that has no external route. */
  network: string;
  /** Egress proxy URL the worker receives (http://host:port). */
  proxyUrl: string;
  /** Shared HMAC secret; must also be configured in the egress proxy. */
  authSecret: string;
  /** Grant lifetime; short by design (milliseconds). */
  authTtlMs: number;
  memoryMb: number;
  cpus: number;
  pidsLimit: number;
  /** Extra time allowed for container startup/teardown around the worker deadline. */
  executionOverheadMs: number;
  maxStdoutBytes: number;
  maxStderrBytes: number;
  orphanMaxAgeMs: number;
  /** Docker CLI binary path. Fixed by trusted configuration. */
  binPath: string;
  /**
   * Worker-specific seccomp profile path from trusted configuration. The
   * provider reads and validates it at construction, then passes the absolute
   * path to the Docker CLI. It is never derived from a step or tool request.
   */
  seccompProfile: string;
  /** Loaded AppArmor profile name passed to Docker. */
  apparmorProfile: string;
  /** Checked-in AppArmor profile artifact, validated at startup. */
  apparmorProfileFile: string;
  /** Require AppArmor enforcement on every worker. */
  apparmorRequired: boolean;
}

export interface DockerRunSpec {
  /** `docker` arguments ending with the image reference. */
  args: readonly string[];
  stdin: string;
  /** Injected as an env file, never as command-line arguments. */
  env: Readonly<Record<string, string>>;
  timeoutMs: number;
  maxStdoutBytes: number;
  maxStderrBytes: number;
  signal?: AbortSignal;
}

export interface DockerRunResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
  cancelled: boolean;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
}

export interface DockerCommandRunner {
  run(spec: DockerRunSpec): Promise<DockerRunResult>;
}

function parseProxyUrl(value: string): string | undefined {
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    return undefined;
  }
  if (url.protocol !== "http:") return undefined;
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") return undefined;
  if (url.pathname !== "/") return undefined;
  if (url.port === "") return undefined;
  const port = Number(url.port);
  if (!Number.isInteger(port) || port < 1 || port > 65_535) return undefined;
  const host = normalizeEgressHost(url.hostname);
  if (host.length === 0) return undefined;
  const rendered = url.hostname.startsWith("[") ? `[${host}]` : host;
  return `http://${rendered}:${port}`;
}

function invalid(message: string): never {
  throw new NotConfiguredError(`docker sandbox configuration invalid: ${message}`);
}

export function validateDockerSandboxConfig(config: DockerSandboxProviderConfig): void {
  if (!IMAGE_PATTERN.test(config.image)) invalid("SANDBOX_DOCKER_IMAGE");
  if (!NETWORK_PATTERN.test(config.network)) invalid("SANDBOX_DOCKER_NETWORK");
  if (parseProxyUrl(config.proxyUrl) === undefined) invalid("SANDBOX_EGRESS_PROXY_URL");
  if (Buffer.byteLength(config.authSecret, "utf8") < 32) {
    invalid("SANDBOX_EGRESS_AUTH_SECRET must be at least 32 bytes");
  }
  if (!Number.isInteger(config.authTtlMs) || config.authTtlMs < 1_000 || config.authTtlMs > 60_000) {
    invalid("SANDBOX_EGRESS_AUTH_TTL_MS");
  }
  if (!Number.isInteger(config.memoryMb) || config.memoryMb < 32 || config.memoryMb > 1_024) {
    invalid("SANDBOX_CONTAINER_MEMORY_MB");
  }
  if (!Number.isFinite(config.cpus) || config.cpus < 0.1 || config.cpus > 4) {
    invalid("SANDBOX_CONTAINER_CPUS");
  }
  if (!Number.isInteger(config.pidsLimit) || config.pidsLimit < 16 || config.pidsLimit > 512) {
    invalid("SANDBOX_CONTAINER_PIDS_LIMIT");
  }
  if (
    !Number.isInteger(config.executionOverheadMs) ||
    config.executionOverheadMs < 0 ||
    config.executionOverheadMs > 10_000
  ) {
    invalid("SANDBOX_CONTAINER_OVERHEAD_MS");
  }
  if (!Number.isInteger(config.maxStdoutBytes) || config.maxStdoutBytes < 1_024) {
    invalid("SANDBOX_WORKER_MAX_STDOUT_BYTES");
  }
  if (!Number.isInteger(config.maxStderrBytes) || config.maxStderrBytes < 1_024) {
    invalid("SANDBOX_WORKER_MAX_STDERR_BYTES");
  }
  if (!Number.isInteger(config.orphanMaxAgeMs) || config.orphanMaxAgeMs < 60_000) {
    invalid("SANDBOX_ORPHAN_MAX_AGE_MS");
  }
  // eslint-disable-next-line no-control-regex
  if (config.binPath.trim().length === 0 || /[\u0000\r\n]/.test(config.binPath)) {
    invalid("SANDBOX_DOCKER_BIN");
  }
  if (
    typeof config.seccompProfile !== "string" ||
    config.seccompProfile.trim().length === 0 ||
    // eslint-disable-next-line no-control-regex
    /[\u0000\r\n]/.test(config.seccompProfile)
  ) {
    invalid("SANDBOX_SECCOMP_PROFILE");
  }
  if (
    typeof config.apparmorProfile !== "string" ||
    !/^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/.test(config.apparmorProfile)
  ) {
    invalid("SANDBOX_APPARMOR_PROFILE");
  }
  if (
    typeof config.apparmorProfileFile !== "string" ||
    config.apparmorProfileFile.trim().length === 0 ||
    // eslint-disable-next-line no-control-regex
    /[\u0000\r\n]/.test(config.apparmorProfileFile)
  ) {
    invalid("SANDBOX_APPARMOR_PROFILE_FILE");
  }
  if (typeof config.apparmorRequired !== "boolean") {
    invalid("SANDBOX_APPARMOR_REQUIRED");
  }
}

export function dockerSandboxConfigFrom(config: Config): DockerSandboxProviderConfig {
  return {
    image: config.SANDBOX_DOCKER_IMAGE,
    network: config.SANDBOX_DOCKER_NETWORK,
    proxyUrl: config.SANDBOX_EGRESS_PROXY_URL,
    authSecret: config.SANDBOX_EGRESS_AUTH_SECRET,
    authTtlMs: config.SANDBOX_EGRESS_AUTH_TTL_MS,
    memoryMb: config.SANDBOX_CONTAINER_MEMORY_MB,
    cpus: config.SANDBOX_CONTAINER_CPUS,
    pidsLimit: config.SANDBOX_CONTAINER_PIDS_LIMIT,
    executionOverheadMs: config.SANDBOX_CONTAINER_OVERHEAD_MS,
    maxStdoutBytes: config.SANDBOX_WORKER_MAX_STDOUT_BYTES,
    maxStderrBytes: config.SANDBOX_WORKER_MAX_STDERR_BYTES,
    orphanMaxAgeMs: config.SANDBOX_ORPHAN_MAX_AGE_MS,
    binPath: config.SANDBOX_DOCKER_BIN,
    seccompProfile: config.SANDBOX_SECCOMP_PROFILE,
    apparmorProfile: config.SANDBOX_APPARMOR_PROFILE,
    apparmorProfileFile: config.SANDBOX_APPARMOR_PROFILE_FILE,
    apparmorRequired: config.SANDBOX_APPARMOR_REQUIRED,
  };
}

/** True when the image reference is pinned by digest. */
export function isDigestPinnedImage(image: string): boolean {
  return /@sha256:[a-f0-9]{64}$/.test(image);
}

function envLines(env: Readonly<Record<string, string>>): string {
  const lines: string[] = [];
  for (const [key, value] of Object.entries(env)) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(key)) throw new Error(`invalid environment name '${key}'`);
    // eslint-disable-next-line no-control-regex
    if (/[\u0000\r\n]/.test(value)) throw new Error(`invalid environment value for '${key}'`);
    lines.push(`${key}=${value}`);
  }
  return lines.length === 0 ? "" : `${lines.join("\n")}\n`;
}

/** Minimal environment for the Docker CLI; application secrets are not passed. */
function dockerCliEnv(): NodeJS.ProcessEnv {
  const allow = ["PATH", "HOME", "DOCKER_HOST", "DOCKER_TLS_VERIFY", "DOCKER_CERT_PATH", "DOCKER_CONTEXT"];
  const env: NodeJS.ProcessEnv = {};
  for (const name of allow) {
    const value = process.env[name];
    if (value !== undefined) env[name] = value;
  }
  return env;
}

/** Production runner: `spawn` with a fixed argument vector and an env file. */
export class SpawnDockerRunner implements DockerCommandRunner {
  constructor(
    private readonly binPath: string,
    private readonly temporaryRoot: string = tmpdir(),
  ) {}

  async run(spec: DockerRunSpec): Promise<DockerRunResult> {
    let directory: string | undefined;
    const args = [...spec.args];
    try {
      if (Object.keys(spec.env).length > 0) {
        directory = await mkdtemp(join(this.temporaryRoot, "agentslab-sandbox-"));
        const envPath = join(directory, "worker.env");
        await writeFile(envPath, envLines(spec.env), { mode: 0o600, flag: "wx" });
        // Insert before the image reference (the final argument).
        args.splice(args.length - 1, 0, "--env-file", envPath);
      }
      return await this.spawn(args, spec);
    } finally {
      if (directory !== undefined) {
        await rm(directory, { recursive: true, force: true }).catch(() => undefined);
      }
    }
  }

  private spawn(args: readonly string[], spec: DockerRunSpec): Promise<DockerRunResult> {
    return new Promise<DockerRunResult>((resolve, reject) => {
      let child: ReturnType<typeof spawn>;
      try {
        child = spawn(this.binPath, args, {
          stdio: ["pipe", "pipe", "pipe"],
          env: dockerCliEnv(),
        });
      } catch (error) {
        reject(error);
        return;
      }

      const stdoutStream = child.stdout;
      const stderrStream = child.stderr;
      const stdinStream = child.stdin;
      if (stdoutStream === null || stderrStream === null || stdinStream === null) {
        child.kill("SIGKILL");
        reject(new Error("docker child process did not expose stdio pipes"));
        return;
      }

      let stdout = "";
      let stderr = "";
      let stdoutBytes = 0;
      let stderrBytes = 0;
      let stdoutTruncated = false;
      let stderrTruncated = false;
      let timedOut = false;
      let cancelled = false;
      let settled = false;

      const kill = (): void => {
        try {
          child.kill("SIGKILL");
        } catch {
          // already exited
        }
      };

      const timer = setTimeout(() => {
        timedOut = true;
        kill();
      }, spec.timeoutMs);

      const onAbort = (): void => {
        cancelled = true;
        kill();
      };
      if (spec.signal !== undefined) {
        if (spec.signal.aborted) onAbort();
        else spec.signal.addEventListener("abort", onAbort, { once: true });
      }

      const cleanup = (): void => {
        clearTimeout(timer);
        spec.signal?.removeEventListener("abort", onAbort);
      };

      stdoutStream.setEncoding("utf8");
      stderrStream.setEncoding("utf8");
      stdoutStream.on("data", (chunk: string) => {
        if (stdoutTruncated) return;
        stdoutBytes += Buffer.byteLength(chunk, "utf8");
        if (stdoutBytes > spec.maxStdoutBytes) {
          stdoutTruncated = true;
          kill();
          return;
        }
        stdout += chunk;
      });
      stderrStream.on("data", (chunk: string) => {
        if (stderrTruncated) return;
        stderrBytes += Buffer.byteLength(chunk, "utf8");
        if (stderrBytes > spec.maxStderrBytes) {
          stderrTruncated = true;
          return;
        }
        stderr += chunk;
      });

      child.on("error", (error) => {
        if (settled) return;
        settled = true;
        cleanup();
        reject(error);
      });

      child.on("close", (code) => {
        if (settled) return;
        settled = true;
        cleanup();
        resolve({
          code,
          stdout,
          stderr,
          timedOut,
          cancelled,
          stdoutTruncated,
          stderrTruncated,
        });
      });

      stdinStream.on("error", () => undefined);
      stdinStream.end(spec.stdin);
    });
  }
}

/**
 * Docker sandbox provider. Every run:
 *
 * 1. re-validates the step against the shared contract;
 * 2. mints a single-use egress grant for the exact host/port/pinned addresses;
 * 3. starts the fixed worker image on the internal worker network;
 * 4. feeds the step on stdin with a hard deadline and output caps;
 * 5. always removes the container and never falls back to local execution.
 */
export class DockerSandboxProvider implements SandboxProvider {
  private imageVerifiedAt: number | undefined;
  private imageCheck: Promise<boolean> | undefined;
  private networkVerifiedAt: number | undefined;
  private networkCheck: Promise<boolean> | undefined;
  private appArmorVerifiedAt: number | undefined;
  private appArmorCheck: Promise<boolean> | undefined;
  private appArmorWarningLogged = false;
  private orphanSweep: Promise<void> | undefined;
  private readonly seccomp: LoadedSeccompProfile;
  private readonly appArmor: LoadedAppArmorProfile;

  constructor(
    private readonly config: DockerSandboxProviderConfig,
    private readonly runner: DockerCommandRunner,
    private readonly log?: Logger,
  ) {
    validateDockerSandboxConfig(config);
    // Fail closed at startup: a missing, malformed or permissive profile must
    // never silently degrade to Docker's default profile or seccomp=unconfined.
    this.seccomp = loadSeccompProfile(config.seccompProfile);
    this.log?.info(
      { path: this.seccomp.path, sha256: this.seccomp.sha256 },
      "sandbox seccomp profile loaded",
    );
    // AppArmor is loaded into the host kernel by the operator. This validates
    // the checked-in artifact and the trusted profile name; kernel support and
    // enforce mode are proven by the probe before the first execution.
    this.appArmor = loadAppArmorProfile(config.apparmorProfileFile, config.apparmorProfile);
    this.log?.info(
      {
        path: this.appArmor.path,
        sha256: this.appArmor.sha256,
        profile: this.appArmor.name,
        required: config.apparmorRequired,
      },
      "sandbox AppArmor profile loaded",
    );
  }

  async run(step: SandboxStep, options: SandboxRunOptions = {}): Promise<SandboxResult> {
    if (!sandboxStepSchema.safeParse(step).success) {
      return { kind: "policy_rejected", reason: "invalid sandbox step" };
    }
    if (options.signal?.aborted) throw new CancelledError("sandbox execution was cancelled");

    const executionId = randomUUID();
    const name = `${CONTAINER_NAME_PREFIX}${executionId}`;
    const scheme: "http" | "https" = step.target.scheme === "http" ? "http" : "https";
    const port = step.target.port ?? (scheme === "https" ? 443 : 80);

    await this.ensureOrphansSwept();
    if (!(await this.ensureImage())) {
      return { kind: "worker_error", reason: "sandbox worker image is not available" };
    }
    // Attest Docker's own view of the network: a bridge network would give the
    // worker direct egress, bypassing the proxy. Fail closed instead.
    if (!(await this.ensureIsolatedNetwork())) {
      return { kind: "worker_error", reason: "sandbox worker network is not isolated" };
    }
    if (!(await this.ensureAppArmor())) {
      return {
        kind: "worker_error",
        reason: "sandbox AppArmor enforcement is not available",
      };
    }
    if (options.signal?.aborted) throw new CancelledError("sandbox execution was cancelled");

    // Mint as late as possible: the grant is short-lived by design.
    let token: string;
    try {
      token = mintEgressGrant(
        {
          executionId,
          host: normalizeEgressHost(step.target.host),
          port,
          addresses: step.target.addresses,
          allowPrivate: step.target.allowPrivate,
          scheme,
          ttlMs: this.config.authTtlMs,
        },
        this.config.authSecret,
      ).token;
    } catch (error) {
      this.log?.warn(
        { err: error, executionId },
        "sandbox egress authorization could not be created",
      );
      return {
        kind: "policy_rejected",
        reason: "sandbox egress authorization could not be created",
      };
    }

    const timeoutMs = Math.min(
      step.request.timeoutMs + this.config.executionOverheadMs,
      20_000,
    );

    let outcome: DockerRunResult;
    try {
      outcome = await this.runner.run({
        args: this.containerArgs(name, executionId),
        stdin: JSON.stringify(step),
        env: {
          SANDBOX_EGRESS_PROXY: parseProxyUrl(this.config.proxyUrl) ?? this.config.proxyUrl,
          SANDBOX_EGRESS_AUTH: token,
          SANDBOX_EXECUTION_ID: executionId,
        },
        timeoutMs,
        maxStdoutBytes: this.config.maxStdoutBytes,
        maxStderrBytes: this.config.maxStderrBytes,
        ...(options.signal !== undefined ? { signal: options.signal } : {}),
      });
    } catch (error) {
      this.log?.error(
        { err: error, executionId, image: this.config.image },
        "sandbox container could not be started",
      );
      return { kind: "worker_error", reason: "sandbox container could not be started" };
    } finally {
      await this.removeContainer(name);
    }

    if (options.signal?.aborted || outcome.cancelled) {
      throw new CancelledError("sandbox execution was cancelled");
    }
    if (outcome.timedOut) {
      this.logDiagnostics(executionId, outcome);
      return { kind: "timeout", reason: "sandbox worker timed out" };
    }
    if (outcome.stdoutTruncated) {
      this.logDiagnostics(executionId, outcome);
      return { kind: "invalid_response", reason: "sandbox worker output exceeded the size limit" };
    }
    if (outcome.code !== 0) {
      this.logDiagnostics(executionId, outcome);
      return { kind: "worker_error", reason: "sandbox worker exited unsuccessfully" };
    }

    this.logDiagnostics(executionId, outcome);
    const stdout = outcome.stdout.trim();
    if (stdout.length === 0) {
      return { kind: "worker_error", reason: "sandbox worker produced no result" };
    }

    let value: unknown;
    try {
      value = JSON.parse(stdout);
    } catch {
      return { kind: "invalid_response", reason: "sandbox worker output was not valid JSON" };
    }

    const result = parseSandboxResult(value);
    if (result.kind !== "http_snapshot") return result;

    // Defense in depth: the executor re-checks these too.
    if (result.response.target !== step.target.canonical) {
      return {
        kind: "invalid_response",
        reason: "sandbox worker result target does not match the dispatched target",
      };
    }
    if (result.response.bodySizeBytes > step.request.maxResponseBytes) {
      return {
        kind: "invalid_response",
        reason: "sandbox worker result exceeds the requested size limit",
      };
    }
    if (result.response.durationMs > step.request.timeoutMs + this.config.executionOverheadMs) {
      return {
        kind: "invalid_response",
        reason: "sandbox worker result duration exceeds the requested timeout",
      };
    }
    return result;
  }

  private containerArgs(name: string, executionId: string): readonly string[] {
    return [
      "run",
      "--name",
      name,
      "--label",
      "agentslab.sandbox=true",
      "--label",
      `agentslab.execution=${executionId}`,
      "--network",
      this.config.network,
      "--pull",
      "never",
      "--log-driver",
      "none",
      "--read-only",
      "--init",
      "--ipc",
      "none",
      "--user",
      "10001:10001",
      "--cap-drop",
      "ALL",
      "--security-opt",
      "no-new-privileges:true",
      // Absolute path from trusted config. The Docker CLI reads the file
      // client-side and sends the compacted JSON to the daemon, so this works
      // with Docker Desktop's VM-based daemon as well as a local daemon.
      "--security-opt",
      `seccomp=${this.seccomp.path}`,
      ...(this.config.apparmorRequired
        ? ["--security-opt", `apparmor=${this.appArmor.name}`]
        : []),
      "--pids-limit",
      String(this.config.pidsLimit),
      "--memory",
      `${this.config.memoryMb}m`,
      "--memory-swap",
      `${this.config.memoryMb}m`,
      "--cpus",
      String(this.config.cpus),
      "--ulimit",
      "nofile=64:64",
      "--interactive",
      this.config.image,
    ];
  }

  private async ensureImage(): Promise<boolean> {
    if (this.imageVerifiedAt !== undefined && Date.now() - this.imageVerifiedAt < IMAGE_CHECK_TTL_MS) {
      return true;
    }
    this.imageCheck ??= this.checkImage().finally(() => {
      this.imageCheck = undefined;
    });
    return this.imageCheck;
  }

  private async checkImage(): Promise<boolean> {
    try {
      const result = await this.runner.run({
        args: ["image", "inspect", "--format", "{{.Id}}", this.config.image],
        stdin: "",
        env: {},
        timeoutMs: 5_000,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
      });
      if (result.code === 0 && !result.timedOut) {
        this.imageVerifiedAt = Date.now();
        return true;
      }
      this.log?.error(
        { image: this.config.image, stderr: this.safeStderr(result.stderr) },
        "sandbox worker image is not available",
      );
      return false;
    } catch (error) {
      this.log?.error({ err: error, image: this.config.image }, "docker is not available");
      return false;
    }
  }

  private async ensureIsolatedNetwork(): Promise<boolean> {
    if (
      this.networkVerifiedAt !== undefined &&
      Date.now() - this.networkVerifiedAt < IMAGE_CHECK_TTL_MS
    ) {
      return true;
    }
    this.networkCheck ??= this.checkNetwork().finally(() => {
      this.networkCheck = undefined;
    });
    return this.networkCheck;
  }

  /**
   * AppArmor is enforced only when the host kernel supports it, the profile is
   * loaded, and the profile is in enforce (not complain) mode. The probe
   * starts the real worker image under the real profile and requires a read of
   * /etc/hostname to fail with EACCES. A host without AppArmor (including
   * Docker Desktop's LinuxKit VM) or a complain-mode profile lets the read
   * succeed, so the probe fails closed.
   */
  private async ensureAppArmor(): Promise<boolean> {
    if (!this.config.apparmorRequired) {
      if (!this.appArmorWarningLogged) {
        this.appArmorWarningLogged = true;
        this.log?.warn(
          { profile: this.appArmor.name },
          "sandbox AppArmor is explicitly disabled; worker containers will not receive an AppArmor profile",
        );
      }
      return true;
    }
    if (
      this.appArmorVerifiedAt !== undefined &&
      Date.now() - this.appArmorVerifiedAt < IMAGE_CHECK_TTL_MS
    ) {
      return true;
    }
    this.appArmorCheck ??= this.checkAppArmor().finally(() => {
      this.appArmorCheck = undefined;
    });
    return this.appArmorCheck;
  }

  private async checkAppArmor(): Promise<boolean> {
    let info: DockerRunResult;
    try {
      info = await this.runner.run({
        args: ["info", "--format", "{{json .SecurityOptions}}"],
        stdin: "",
        env: {},
        timeoutMs: 5_000,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
      });
    } catch (error) {
      this.log?.error({ err: error }, "docker is not available for AppArmor check");
      return false;
    }
    if (info.code !== 0 || info.timedOut) {
      this.log?.error(
        { stderr: this.safeStderr(info.stderr) },
        "sandbox AppArmor support check failed",
      );
      return false;
    }

    let securityOptions: unknown;
    try {
      securityOptions = JSON.parse(info.stdout.trim());
    } catch {
      this.log?.error("sandbox AppArmor support check returned invalid JSON");
      return false;
    }
    const supported =
      Array.isArray(securityOptions) &&
      securityOptions.some(
        (entry) => typeof entry === "string" && entry.startsWith("name=apparmor"),
      );
    if (!supported) {
      this.log?.error(
        { securityOptions, profile: this.appArmor.name },
        "sandbox AppArmor is not supported by the Docker host",
      );
      return false;
    }

    const name = `${CONTAINER_NAME_PREFIX}probe-${randomUUID()}`;
    // The script exits 0 only when Node starts under the profile and AppArmor
    // denies /etc/hostname with EACCES. A complain-mode profile or missing
    // enforcement reads the file and exits 3.
    const probeScript =
      'const fs=require("fs");try{fs.readFileSync("/etc/hostname");process.exit(3)}catch(e){process.exit(e.code==="EACCES"?0:4)}';
    let probe: DockerRunResult;
    try {
      probe = await this.runner.run({
        args: [
          "run",
          "--name",
          name,
          "--label",
          "agentslab.sandbox=true",
          "--label",
          "agentslab.probe=apparmor",
          "--network",
          "none",
          "--pull",
          "never",
          "--log-driver",
          "none",
          "--read-only",
          "--init",
          "--ipc",
          "none",
          "--user",
          "10001:10001",
          "--cap-drop",
          "ALL",
          "--security-opt",
          "no-new-privileges:true",
          "--security-opt",
          `seccomp=${this.seccomp.path}`,
          "--security-opt",
          `apparmor=${this.appArmor.name}`,
          "--pids-limit",
          "32",
          "--memory",
          "96m",
          "--memory-swap",
          "96m",
          "--cpus",
          "0.1",
          "--ulimit",
          "nofile=64:64",
          "--entrypoint",
          "/usr/local/bin/node",
          this.config.image,
          "-e",
          probeScript,
        ],
        stdin: "",
        env: {},
        timeoutMs: 10_000,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
      });
    } catch (error) {
      this.log?.error({ err: error, profile: this.appArmor.name }, "sandbox AppArmor probe failed");
      return false;
    } finally {
      await this.removeContainer(name);
    }

    if (probe.code === 0 && !probe.timedOut && !probe.cancelled) {
      this.appArmorVerifiedAt = Date.now();
      this.log?.info({ profile: this.appArmor.name }, "sandbox AppArmor enforcement verified");
      return true;
    }
    this.log?.error(
      {
        profile: this.appArmor.name,
        code: probe.code,
        timedOut: probe.timedOut,
        stderr: this.safeStderr(probe.stderr),
      },
      "sandbox AppArmor is not enforcing the worker profile",
    );
    return false;
  }

  /**
   * `internal: true` is the Docker-enforced property that removes the external
   * route. The provider refuses to start a worker unless Docker reports it.
   */
  private async checkNetwork(): Promise<boolean> {
    try {
      const result = await this.runner.run({
        args: ["network", "inspect", "--format", "{{.Internal}}", this.config.network],
        stdin: "",
        env: {},
        timeoutMs: 5_000,
        maxStdoutBytes: 1_024,
        maxStderrBytes: 4_096,
      });
      if (result.code === 0 && result.stdout.trim() === "true") {
        this.networkVerifiedAt = Date.now();
        return true;
      }
      this.log?.error(
        {
          network: this.config.network,
          internal: this.safeStderr(result.stdout),
          stderr: this.safeStderr(result.stderr),
        },
        "sandbox worker network is not isolated",
      );
      return false;
    } catch (error) {
      this.log?.error({ err: error, network: this.config.network }, "docker is not available");
      return false;
    }
  }

  private async removeContainer(name: string): Promise<void> {
    try {
      const result = await this.runner.run({
        args: ["rm", "-f", "--volumes", name],
        stdin: "",
        env: {},
        timeoutMs: 10_000,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
      });
      if (result.code !== 0 && !/no such container/i.test(result.stderr)) {
        this.log?.warn({ name, stderr: this.safeStderr(result.stderr) }, "sandbox container cleanup failed");
      }
    } catch (error) {
      this.log?.warn({ err: error, name }, "sandbox container cleanup failed");
    }
  }

  private async ensureOrphansSwept(): Promise<void> {
    this.orphanSweep ??= this.sweepOrphans();
    return this.orphanSweep;
  }

  /** Best-effort cleanup of containers left by crashed provider processes. */
  private async sweepOrphans(): Promise<void> {
    try {
      const ageSeconds = Math.ceil(this.config.orphanMaxAgeMs / 1_000);
      const listed = await this.runner.run({
        args: [
          "ps",
          "-aq",
          "--filter",
          "label=agentslab.sandbox=true",
          "--filter",
          `until=${ageSeconds}s`,
        ],
        stdin: "",
        env: {},
        timeoutMs: 10_000,
        maxStdoutBytes: 64 * 1024,
        maxStderrBytes: 4_096,
      });
      if (listed.code !== 0) {
        this.log?.warn({ stderr: this.safeStderr(listed.stderr) }, "sandbox orphan sweep failed");
        return;
      }
      const ids = listed.stdout
        .split(/\s+/)
        .map((value) => value.trim())
        .filter((value) => CONTAINER_ID_PATTERN.test(value));
      if (ids.length === 0) return;
      await this.runner.run({
        args: ["rm", "-f", ...ids],
        stdin: "",
        env: {},
        timeoutMs: 10_000,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
      });
      this.log?.info({ removed: ids.length }, "removed orphaned sandbox containers");
    } catch (error) {
      this.log?.warn({ err: error }, "sandbox orphan sweep failed");
    }
  }

  private logDiagnostics(executionId: string, outcome: DockerRunResult): void {
    if (outcome.stderr.length === 0) return;
    this.log?.warn(
      { executionId, stderr: this.safeStderr(outcome.stderr) },
      "sandbox worker diagnostics",
    );
  }

  private safeStderr(stderr: string): string {
    return redactSecrets(stderr).slice(0, 2_048);
  }
}
