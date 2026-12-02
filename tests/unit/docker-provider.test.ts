import { chmod, mkdtemp, readFile, readdir, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/core/config.js";
import { NotConfiguredError } from "../../src/core/errors.js";
import { CancelledError } from "../../src/core/resilience/errors.js";
import { buildSecurityProviders } from "../../src/security/build.js";
import { createLogger } from "../../src/core/logger.js";
import {
  DockerSandboxProvider,
  SpawnDockerRunner,
  dockerSandboxConfigFrom,
  isDigestPinnedImage,
  validateDockerSandboxConfig,
  type DockerCommandRunner,
  type DockerRunResult,
  type DockerRunSpec,
  type DockerSandboxProviderConfig,
} from "../../src/security/sandbox/docker-provider.js";
import { verifyEgressGrant } from "../../src/security/sandbox/egress-auth.js";
import type { HttpSnapshotStep } from "../../src/security/protocols.js";

const SECRET = "d".repeat(40);
const seccompProfile = fileURLToPath(
  new URL("../../sandbox/http-worker/seccomp/worker-seccomp.json", import.meta.url),
);
const apparmorProfileFile = fileURLToPath(
  new URL("../../sandbox/http-worker/apparmor/http-snapshot-worker", import.meta.url),
);

const config: DockerSandboxProviderConfig = {
  image: "agent-sec-lab/http-snapshot-worker:test",
  network: "agentslab-test-worker-net",
  proxyUrl: "http://sandbox-egress-proxy:3128",
  authSecret: SECRET,
  authTtlMs: 30_000,
  memoryMb: 128,
  cpus: 0.5,
  pidsLimit: 64,
  executionOverheadMs: 5_000,
  maxStdoutBytes: 131_072,
  maxStderrBytes: 65_536,
  orphanMaxAgeMs: 900_000,
  binPath: "docker",
  seccompProfile,
  apparmorProfile: "http-snapshot-worker",
  apparmorProfileFile,
  apparmorRequired: false,
};

function step(): HttpSnapshotStep {
  return {
    operation: "http.snapshot",
    request: { method: "GET", timeoutMs: 2_000, maxResponseBytes: 64 * 1024 },
    target: {
      input: "https://example.test/health",
      canonical: "https://example.test/health",
      host: "example.test",
      scheme: "https",
      port: 443,
      addresses: ["93.184.216.34"],
      allowPrivate: false,
    },
    constraints: { maxRedirects: 0, allowPrivate: false, pinAddresses: true },
  };
}

function snapshotStdout(target = "https://example.test/health"): string {
  return JSON.stringify({
    kind: "http_snapshot",
    response: {
      target,
      statusCode: 200,
      headers: { "content-type": "text/html" },
      bodySizeBytes: 12,
      bodyTruncated: false,
      durationMs: 30,
    },
  });
}

function result(overrides: Partial<DockerRunResult> = {}): DockerRunResult {
  return {
    code: 0,
    stdout: "",
    stderr: "",
    timedOut: false,
    cancelled: false,
    stdoutTruncated: false,
    stderrTruncated: false,
    ...overrides,
  };
}

type Handler = (spec: DockerRunSpec) => Promise<DockerRunResult> | DockerRunResult;

class FakeRunner implements DockerCommandRunner {
  readonly specs: DockerRunSpec[] = [];
  constructor(private readonly handler: Handler) {}

  async run(spec: DockerRunSpec): Promise<DockerRunResult> {
    this.specs.push(spec);
    return this.handler(spec);
  }
}

function dockerHandler(runResult: DockerRunResult): Handler {
  return (spec) => {
    switch (spec.args[0]) {
      case "image":
        return result({ stdout: "sha256:abcdef" });
      case "network":
        return result({ stdout: "true" });
      case "ps":
        return result({ stdout: "" });
      case "rm":
        return result();
      case "run":
        return runResult;
      default:
        return result({ code: 1, stderr: "unexpected command" });
    }
  };
}

function runSpecOf(runner: FakeRunner): DockerRunSpec {
  const spec = runner.specs.find((entry) => entry.args[0] === "run");
  if (spec === undefined) throw new Error("expected a docker run command");
  return spec;
}

function mainRunSpecOf(runner: FakeRunner): DockerRunSpec {
  const specs = runner.specs.filter(
    (entry) => entry.args[0] === "run" && !entry.args.includes("--entrypoint"),
  );
  const spec = specs[specs.length - 1];
  if (spec === undefined) throw new Error("expected a worker docker run command");
  return spec;
}

function appArmorHandler(runResult: DockerRunResult, probeResult: DockerRunResult = result()): Handler {
  const fallback = dockerHandler(runResult);
  return (spec) => {
    if (spec.args[0] === "info") {
      return result({
        stdout: JSON.stringify(["name=apparmor", "name=seccomp,profile=builtin"]),
      });
    }
    if (spec.args[0] === "run" && spec.args.includes("--entrypoint")) return probeResult;
    return fallback(spec);
  };
}

function cleanupSpecOf(runner: FakeRunner, name: string): DockerRunSpec | undefined {
  return runner.specs.find(
    (entry) => entry.args[0] === "rm" && entry.args[1] === "-f" && entry.args.includes(name),
  );
}

function argAfter(args: readonly string[], flag: string): string | undefined {
  const index = args.indexOf(flag);
  return index < 0 ? undefined : args[index + 1];
}

describe("DockerSandboxProvider", () => {
  it("runs the fixed worker image with isolation, limits and a per-execution grant", async () => {
    const runner = new FakeRunner(dockerHandler(result({ stdout: snapshotStdout() })));
    const provider = new DockerSandboxProvider(config, runner);

    const value = step();
    const outcome = await provider.run(value);

    expect(outcome).toMatchObject({
      kind: "http_snapshot",
      response: { target: "https://example.test/health", statusCode: 200 },
    });

    const spec = runSpecOf(runner);
    const name = argAfter(spec.args, "--name");
    expect(name).toMatch(/^agentslab-sandbox-[0-9a-f-]{36}$/);
    expect(name).not.toContain("example.test");
    expect(spec.args[spec.args.length - 1]).toBe(config.image);
    expect(spec.args).toEqual(expect.arrayContaining([
      "--network",
      config.network,
      "--pull",
      "never",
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
      `seccomp=${seccompProfile}`,
      "--pids-limit",
      "64",
      "--memory",
      "128m",
      "--memory-swap",
      "128m",
      "--cpus",
      "0.5",
      "--ulimit",
      "nofile=64:64",
      "--interactive",
    ]));
    expect(spec.args).not.toContain("--privileged");
    expect(spec.args).not.toContain("--network=host");
    expect(spec.args.join(" ")).not.toContain("docker.sock");
    expect(spec.args.join(" ")).not.toContain("-v");
    // AppArmor is explicitly disabled in this unit configuration; the trusted
    // profile name must never appear as apparmor=unconfined.
    expect(spec.args.join(" ")).not.toContain("apparmor=");
    // The worker-specific profile is applied, not Docker's default and never
    // seccomp=unconfined. The path is absolute and comes from trusted config.
    expect(spec.args).toContain(`seccomp=${seccompProfile}`);
    expect(spec.args.join(" ")).not.toContain("seccomp=unconfined");
    expect(seccompProfile.startsWith("/")).toBe(true);

    expect(spec.stdin).toBe(JSON.stringify(value));
    expect(spec.env.SANDBOX_EGRESS_PROXY).toBe(config.proxyUrl);

    const executionId = spec.env.SANDBOX_EXECUTION_ID!;
    expect(name).toBe(`agentslab-sandbox-${executionId}`);
    expect(spec.args).toContain(`agentslab.execution=${executionId}`);

    const grant = verifyEgressGrant(spec.env.SANDBOX_EGRESS_AUTH!, SECRET);
    expect(grant.valid).toBe(true);
    if (grant.valid) {
      expect(grant.payload).toMatchObject({
        executionId,
        host: "example.test",
        port: 443,
        addresses: ["93.184.216.34"],
        allowPrivate: false,
        scheme: "https",
      });
    }

    // Diagnostics never leak into the structured result.
    expect(JSON.stringify(outcome)).not.toContain(SECRET);

    // The image and network isolation are checked, and the container is always
    // removed.
    expect(runner.specs.some((entry) => entry.args[0] === "image")).toBe(true);
    const networkInspect = runner.specs.find((entry) => entry.args[0] === "network");
    expect(networkInspect?.args).toEqual([
      "network",
      "inspect",
      "--format",
      "{{.Internal}}",
      config.network,
    ]);
    expect(cleanupSpecOf(runner, name!)).toBeDefined();
  });

  it("rejects an invalid step without starting a container", async () => {
    const runner = new FakeRunner(dockerHandler(result()));
    const provider = new DockerSandboxProvider(config, runner);
    const invalid = { ...step(), request: { ...step().request, method: "POST" } };

    await expect(provider.run(invalid as unknown as HttpSnapshotStep)).resolves.toEqual({
      kind: "policy_rejected",
      reason: "invalid sandbox step",
    });
    expect(runner.specs.some((entry) => entry.args[0] === "run")).toBe(false);
  });

  it("rejects a step whose target pins a prohibited address", async () => {
    const runner = new FakeRunner(dockerHandler(result()));
    const provider = new DockerSandboxProvider(config, runner);
    const invalid = step();
    const bad = {
      ...invalid,
      target: { ...invalid.target, addresses: ["127.0.0.1"] },
    };

    await expect(provider.run(bad)).resolves.toMatchObject({ kind: "policy_rejected" });
    expect(runner.specs.some((entry) => entry.args[0] === "run")).toBe(false);
  });

  it("rejects invalid worker output and contract violations", async () => {
    const cases: Array<[string, string]> = [
      ["not json", "invalid_response"],
      [JSON.stringify({ ok: true }), "invalid_response"],
      [snapshotStdout("https://other.test/"), "invalid_response"],
      [
        JSON.stringify({
          kind: "http_snapshot",
          response: {
            target: "https://example.test/health",
            statusCode: 200,
            headers: {},
            bodySizeBytes: 70 * 1024,
            bodyTruncated: false,
            durationMs: 30,
          },
        }),
        "invalid_response",
      ],
      [
        JSON.stringify({
          kind: "http_snapshot",
          response: {
            target: "https://example.test/health",
            statusCode: 200,
            headers: { "set-cookie": "secret" },
            bodySizeBytes: 1,
            bodyTruncated: false,
            durationMs: 30,
          },
        }),
        "invalid_response",
      ],
    ];

    for (const [stdout, kind] of cases) {
      const runner = new FakeRunner(dockerHandler(result({ stdout })));
      const provider = new DockerSandboxProvider(config, runner);
      await expect(provider.run(step())).resolves.toMatchObject({ kind });
    }
  });

  it("maps timeout, resource exhaustion and non-zero exits to safe failures", async () => {
    const cases: Array<[DockerRunResult, string]> = [
      [result({ timedOut: true }), "timeout"],
      [result({ code: 137, stderr: "OOMKilled" }), "worker_error"],
      [result({ code: 1, stderr: "boom" }), "worker_error"],
      [result({ code: 0, stdout: snapshotStdout(), stdoutTruncated: true }), "invalid_response"],
    ];

    for (const [runResult, kind] of cases) {
      const runner = new FakeRunner(dockerHandler(runResult));
      const provider = new DockerSandboxProvider(config, runner);
      const outcome = await provider.run(step());
      expect(outcome.kind).toBe(kind);
      const name = argAfter(runSpecOf(runner).args, "--name");
      expect(cleanupSpecOf(runner, name!)).toBeDefined();
      expect(JSON.stringify(outcome)).not.toContain("OOMKilled");
    }
  });

  it("applies the loaded AppArmor profile and proves enforce mode before execution", async () => {
    const runner = new FakeRunner(appArmorHandler(result({ stdout: snapshotStdout() })));
    const provider = new DockerSandboxProvider(
      { ...config, apparmorRequired: true },
      runner,
    );

    await expect(provider.run(step())).resolves.toMatchObject({ kind: "http_snapshot" });

    const probe = runner.specs.find(
      (entry) => entry.args[0] === "run" && entry.args.includes("--entrypoint"),
    );
    expect(probe?.args).toEqual(
      expect.arrayContaining([
        "--security-opt",
        "apparmor=http-snapshot-worker",
        "--security-opt",
        `seccomp=${seccompProfile}`,
        "--security-opt",
        "no-new-privileges:true",
        "--network",
        "none",
        "--read-only",
        "--init",
        "--cap-drop",
        "ALL",
        "--entrypoint",
        "/usr/local/bin/node",
      ]),
    );
    expect(probe?.args.join(" ")).not.toContain("apparmor=unconfined");
    expect(probe?.args.join(" ")).toContain('"/etc/hostname"');

    const main = mainRunSpecOf(runner);
    expect(main.args).toEqual(
      expect.arrayContaining([
        "--security-opt",
        "no-new-privileges:true",
        "--security-opt",
        `seccomp=${seccompProfile}`,
        "--security-opt",
        "apparmor=http-snapshot-worker",
      ]),
    );
    expect(main.args.join(" ")).not.toContain("apparmor=unconfined");
    // The probe container is cleaned up as well as the worker container.
    const probeName = argAfter(probe!.args, "--name")!;
    expect(cleanupSpecOf(runner, probeName)).toBeDefined();
    expect(cleanupSpecOf(runner, argAfter(main.args, "--name")!)).toBeDefined();
  });

  it("fails closed when the host does not support AppArmor", async () => {
    const runner = new FakeRunner((spec) => {
      if (spec.args[0] === "info") {
        return result({ stdout: JSON.stringify(["name=seccomp,profile=builtin"]) });
      }
      return dockerHandler(result({ stdout: snapshotStdout() }))(spec);
    });
    const provider = new DockerSandboxProvider({ ...config, apparmorRequired: true }, runner);

    await expect(provider.run(step())).resolves.toEqual({
      kind: "worker_error",
      reason: "sandbox AppArmor enforcement is not available",
    });
    expect(runner.specs.some((entry) => entry.args[0] === "run")).toBe(false);
  });

  it("fails closed when the profile is loaded but not enforcing", async () => {
    const runner = new FakeRunner(
      appArmorHandler(result({ stdout: snapshotStdout() }), result({ code: 3 })),
    );
    const provider = new DockerSandboxProvider({ ...config, apparmorRequired: true }, runner);

    await expect(provider.run(step())).resolves.toEqual({
      kind: "worker_error",
      reason: "sandbox AppArmor enforcement is not available",
    });
    const probe = runner.specs.find(
      (entry) => entry.args[0] === "run" && entry.args.includes("--entrypoint"),
    );
    expect(probe).toBeDefined();
    expect(runner.specs.some((entry) => entry.args[0] === "run" && !entry.args.includes("--entrypoint"))).toBe(false);
    expect(cleanupSpecOf(runner, argAfter(probe!.args, "--name")!)).toBeDefined();
  });

  it("removes the container when the Docker runner throws", async () => {    const runner = new FakeRunner((spec) => {
      if (spec.args[0] === "run") throw new Error("docker daemon unavailable");
      if (spec.args[0] === "image") return result({ stdout: "sha256:abc" });
      if (spec.args[0] === "network") return result({ stdout: "true" });
      if (spec.args[0] === "ps") return result();
      return result();
    });
    const provider = new DockerSandboxProvider(config, runner);

    await expect(provider.run(step())).resolves.toEqual({
      kind: "worker_error",
      reason: "sandbox container could not be started",
    });
    const runSpec = runner.specs.find((entry) => entry.args[0] === "run")!;
    const name = argAfter(runSpec.args, "--name")!;
    expect(cleanupSpecOf(runner, name)).toBeDefined();
  });

  it("fails closed when Docker or the worker image is unavailable", async () => {
    const noDocker = new FakeRunner(() => {
      throw new Error("spawn docker ENOENT");
    });
    await expect(new DockerSandboxProvider(config, noDocker).run(step())).resolves.toMatchObject({
      kind: "worker_error",
      reason: "sandbox worker image is not available",
    });
    expect(noDocker.specs.some((entry) => entry.args[0] === "run")).toBe(false);

    const missingImage = new FakeRunner((spec) => {
      if (spec.args[0] === "image") return result({ code: 1, stderr: "No such image" });
      if (spec.args[0] === "ps") return result();
      return result();
    });
    await expect(new DockerSandboxProvider(config, missingImage).run(step())).resolves.toMatchObject({
      kind: "worker_error",
      reason: "sandbox worker image is not available",
    });
    expect(missingImage.specs.some((entry) => entry.args[0] === "run")).toBe(false);
  });

  it("refuses to run on a worker network that Docker does not report as internal", async () => {
    const runner = new FakeRunner((spec) => {
      if (spec.args[0] === "ps") return result();
      if (spec.args[0] === "image") return result({ stdout: "sha256:abc" });
      if (spec.args[0] === "network") return result({ stdout: "false" });
      return result();
    });
    const provider = new DockerSandboxProvider(config, runner);

    await expect(provider.run(step())).resolves.toEqual({
      kind: "worker_error",
      reason: "sandbox worker network is not isolated",
    });
    expect(runner.specs.some((entry) => entry.args[0] === "run")).toBe(false);
  });

  it("sweeps orphaned containers before starting a new execution", async () => {
    const runner = new FakeRunner((spec) => {
      if (spec.args[0] === "ps") return result({ stdout: "abcdef123456\n0123456789ab\n" });
      if (spec.args[0] === "image") return result({ stdout: "sha256:abc" });
      if (spec.args[0] === "network") return result({ stdout: "true" });
      if (spec.args[0] === "rm") return result();
      return result({ stdout: snapshotStdout() });
    });
    const provider = new DockerSandboxProvider(config, runner);

    await provider.run(step());

    const ps = runner.specs.find((entry) => entry.args[0] === "ps");
    expect(ps?.args).toContain("label=agentslab.sandbox=true");
    expect(ps?.args.join(" ")).toContain("until=");
    const sweep = runner.specs.find(
      (entry) => entry.args[0] === "rm" && entry.args.includes("abcdef123456"),
    );
    expect(sweep?.args).toEqual(expect.arrayContaining(["abcdef123456", "0123456789ab"]));
  });

  it("rejects cancellation before and during execution, with cleanup", async () => {
    const preRunner = new FakeRunner(dockerHandler(result({ stdout: snapshotStdout() })));
    const pre = new AbortController();
    pre.abort();
    await expect(
      new DockerSandboxProvider(config, preRunner).run(step(), { signal: pre.signal }),
    ).rejects.toBeInstanceOf(CancelledError);
    expect(preRunner.specs).toHaveLength(0);

    const controller = new AbortController();
    let started: (() => void) | undefined;
    const startedPromise = new Promise<void>((resolve) => {
      started = resolve;
    });
    const midRunner = new FakeRunner((spec) => {
      if (spec.args[0] === "ps" || spec.args[0] === "image") return result({ stdout: "x" });
      if (spec.args[0] === "network") return result({ stdout: "true" });
      if (spec.args[0] === "run") {
        started?.();
        return new Promise<DockerRunResult>((resolve) => {
          spec.signal?.addEventListener("abort", () => resolve(result({ cancelled: true })), {
            once: true,
          });
        });
      }
      return result();
    });
    const provider = new DockerSandboxProvider(config, midRunner);
    const pending = provider.run(step(), { signal: controller.signal });
    await startedPromise;
    controller.abort();

    await expect(pending).rejects.toBeInstanceOf(CancelledError);
    const runSpec = runSpecOf(midRunner);
    const name = argAfter(runSpec.args, "--name")!;
    expect(cleanupSpecOf(midRunner, name)).toBeDefined();
  });

  it("validates security-relevant configuration at construction", () => {
    for (const override of [
      { image: "-rm" },
      { image: "" },
      { network: "host network" },
      { proxyUrl: "https://proxy:3128" },
      { proxyUrl: "http://proxy" },
      { authSecret: "short" },
      { memoryMb: 8 },
      { cpus: 0 },
      { pidsLimit: 1 },
      { maxStdoutBytes: 10 },
      { binPath: "" },
      { seccompProfile: "" },
      { apparmorProfile: "../escape" },
      { apparmorProfile: "" },
      { apparmorProfileFile: "" },
      { apparmorRequired: "yes" as unknown as boolean },
    ]) {
      expect(() => new DockerSandboxProvider({ ...config, ...override }, new FakeRunner(dockerHandler(result())))).toThrow(
        NotConfiguredError,
      );
    }
    expect(() => validateDockerSandboxConfig(config)).not.toThrow();
  });

  it("fails closed when the seccomp profile is missing, invalid or permissive", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentslab-seccomp-profile-"));
    try {
      const runner = new FakeRunner(dockerHandler(result({ stdout: snapshotStdout() })));
      expect(
        () =>
          new DockerSandboxProvider(
            { ...config, seccompProfile: join(root, "missing.json") },
            runner,
          ),
      ).toThrow(NotConfiguredError);

      const invalid = join(root, "invalid.json");
      await writeFile(invalid, "{ not json");
      expect(() => new DockerSandboxProvider({ ...config, seccompProfile: invalid }, runner)).toThrow(
        NotConfiguredError,
      );

      const permissive = join(root, "permissive.json");
      const profile = JSON.parse(await readFile(seccompProfile, "utf8")) as Record<string, unknown>;
      await writeFile(
        permissive,
        JSON.stringify({ ...profile, defaultAction: "SCMP_ACT_ALLOW" }),
      );
      expect(
        () => new DockerSandboxProvider({ ...config, seccompProfile: permissive }, runner),
      ).toThrow(/defaultAction/);

      // None of the failures may start a container.
      expect(runner.specs).toHaveLength(0);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("fails closed when the AppArmor profile is missing or invalid", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentslab-apparmor-profile-"));
    try {
      const runner = new FakeRunner(dockerHandler(result({ stdout: snapshotStdout() })));
      expect(
        () =>
          new DockerSandboxProvider(
            { ...config, apparmorProfileFile: join(root, "missing") },
            runner,
          ),
      ).toThrow(NotConfiguredError);

      const complain = join(root, "complain");
      await writeFile(
        complain,
        [
          "#include <tunables/global>",
          "profile http-snapshot-worker flags=(attach_disconnected,mediate_deleted,complain) {",
          "  deny capability,",
          "  /app/ r,",
          "  /app/** r,",
          "  /usr/local/bin/node rix,",
          "  /etc/ssl/certs/** r,",
          "  network inet stream,",
          "}",
        ].join("\n"),
      );
      expect(
        () =>
          new DockerSandboxProvider(
            { ...config, apparmorProfileFile: complain },
            runner,
          ),
      ).toThrow(/complain/);

      const mismatch = join(root, "mismatch");
      await writeFile(
        mismatch,
        "profile not-the-worker flags=(attach_disconnected,mediate_deleted) {\n}\n",
      );
      expect(
        () =>
          new DockerSandboxProvider(
            { ...config, apparmorProfileFile: mismatch },
            runner,
          ),
      ).toThrow(/does not match/);

      expect(runner.specs).toHaveLength(0);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("detects digest-pinned images", () => {
    expect(isDigestPinnedImage(`image@sha256:${"a".repeat(64)}`)).toBe(true);
    expect(isDigestPinnedImage("image:tag")).toBe(false);
  });
});

describe("SpawnDockerRunner", () => {
  it("passes worker environment through a private env file, never argv", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentslab-runner-test-"));
    try {
      const script = join(root, "probe.cjs");
      await writeFile(
        script,
        [
          "#!/usr/bin/env node",
          'const fs = require("node:fs");',
          "const args = process.argv.slice(2);",
          'const i = args.indexOf("--env-file");',
          'const content = i >= 0 ? fs.readFileSync(args[i + 1], "utf8") : "";',
          'const mode = i >= 0 ? (fs.statSync(args[i + 1]).mode & 0o777).toString(8) : "";',
          "process.stdout.write(JSON.stringify({ args, content, mode }));",
        ].join("\n"),
      );
      await chmod(script, 0o755);
      const runner = new SpawnDockerRunner(script, root);
      const outcome = await runner.run({
        args: ["run", "--name", "probe", "worker-image:test"],
        stdin: "",
        env: {
          SANDBOX_EGRESS_AUTH: "v1.payload.signature",
          SANDBOX_EGRESS_PROXY: "http://proxy:3128",
        },
        timeoutMs: 5_000,
        maxStdoutBytes: 16_384,
        maxStderrBytes: 16_384,
      });

      expect(outcome.code).toBe(0);
      const parsed = JSON.parse(outcome.stdout) as {
        args: string[];
        content: string;
        mode: string;
      };
      expect(parsed.args).toHaveLength(6);
      expect(parsed.args[3]).toBe("--env-file");
      expect(parsed.args[5]).toBe("worker-image:test");
      expect(parsed.args.join(" ")).not.toContain("v1.payload.signature");
      expect(parsed.content).toContain("SANDBOX_EGRESS_AUTH=v1.payload.signature");
      expect(parsed.content).toContain("SANDBOX_EGRESS_PROXY=http://proxy:3128");
      expect(parsed.mode).toBe("600");
      // The private env directory is removed after the command completes.
      expect(await readdir(root)).toEqual(["probe.cjs"]);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("kills a hanging command at the deadline", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentslab-runner-timeout-"));
    try {
      const script = join(root, "hang.cjs");
      await writeFile(script, "#!/usr/bin/env node\nsetInterval(() => {}, 1000);\n");
      await chmod(script, 0o755);
      const runner = new SpawnDockerRunner(script, root);
      const started = Date.now();

      const outcome = await runner.run({
        args: ["run", "worker-image:test"],
        stdin: "",
        env: {},
        timeoutMs: 150,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
      });

      expect(outcome.timedOut).toBe(true);
      expect(Date.now() - started).toBeLessThan(2_000);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("kills a running command when the execution is cancelled", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentslab-runner-cancel-"));
    try {
      const script = join(root, "hang.cjs");
      await writeFile(script, "#!/usr/bin/env node\nsetInterval(() => {}, 1000);\n");
      await chmod(script, 0o755);
      const runner = new SpawnDockerRunner(script, root);
      const controller = new AbortController();
      const pending = runner.run({
        args: ["run", "worker-image:test"],
        stdin: "",
        env: {},
        timeoutMs: 5_000,
        maxStdoutBytes: 4_096,
        maxStderrBytes: 4_096,
        signal: controller.signal,
      });
      await new Promise<void>((resolve) => setTimeout(resolve, 50));
      controller.abort();

      const outcome = await pending;
      expect(outcome.cancelled).toBe(true);
      expect(outcome.timedOut).toBe(false);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("stops and truncates output that exceeds the configured cap", async () => {
    const root = await mkdtemp(join(tmpdir(), "agentslab-runner-cap-"));
    try {
      const script = join(root, "flood.cjs");
      await writeFile(
        script,
        '#!/usr/bin/env node\nprocess.stdout.write("x".repeat(10000));\nsetInterval(() => {}, 1000);\n',
      );
      await chmod(script, 0o755);
      const runner = new SpawnDockerRunner(script, root);

      const outcome = await runner.run({
        args: ["run", "worker-image:test"],
        stdin: "",
        env: {},
        timeoutMs: 5_000,
        maxStdoutBytes: 1_024,
        maxStderrBytes: 1_024,
      });

      expect(outcome.stdoutTruncated).toBe(true);
      expect(outcome.stdout.length).toBeLessThan(10_000);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });
});

describe("Docker sandbox configuration wiring", () => {
  const env: NodeJS.ProcessEnv = {
    NODE_ENV: "test",
    SANDBOX_PROVIDER: "docker",
    SANDBOX_DOCKER_IMAGE: "agent-sec-lab/http-snapshot-worker:test",
    SANDBOX_EGRESS_PROXY_URL: "http://sandbox-egress-proxy:3128",
    SANDBOX_EGRESS_AUTH_SECRET: SECRET,
    SANDBOX_SECCOMP_PROFILE: seccompProfile,
    SANDBOX_APPARMOR_PROFILE_FILE: apparmorProfileFile,
    SANDBOX_APPARMOR_REQUIRED: "false",
  };
  const log = createLogger("error");

  it("builds the Docker provider from trusted configuration", () => {
    const config = loadConfig(env);
    expect(config.SANDBOX_PROVIDER).toBe("docker");
    expect(dockerSandboxConfigFrom(config).image).toBe(env.SANDBOX_DOCKER_IMAGE);
    expect(dockerSandboxConfigFrom(config).seccompProfile).toBe(seccompProfile);
    expect(dockerSandboxConfigFrom(config).apparmorProfile).toBe("http-snapshot-worker");
    expect(dockerSandboxConfigFrom(config).apparmorProfileFile).toBe(apparmorProfileFile);
    expect(dockerSandboxConfigFrom(config).apparmorRequired).toBe(false);
    const providers = buildSecurityProviders(config, log, "worker", env);
    expect(providers.sandbox).toBeInstanceOf(DockerSandboxProvider);
  });

  it("fails startup when the configured seccomp profile cannot be loaded", () => {
    const missing = loadConfig({
      ...env,
      SANDBOX_SECCOMP_PROFILE: join(tmpdir(), "agentslab-missing-seccomp-profile.json"),
    });
    expect(() => buildSecurityProviders(missing, log, "worker", env)).toThrow(NotConfiguredError);
  });

  it("fails startup instead of falling back when required settings are missing", () => {
    const noImage = loadConfig({ ...env, SANDBOX_DOCKER_IMAGE: "" });
    expect(() => buildSecurityProviders(noImage, log, "worker", env)).toThrow(NotConfiguredError);

    const noSecret = loadConfig({ ...env, SANDBOX_EGRESS_AUTH_SECRET: "" });
    expect(() => buildSecurityProviders(noSecret, log, "worker", env)).toThrow(NotConfiguredError);
  });

  it("rejects the removed local-execution mode", () => {
    expect(() => loadConfig({ SANDBOX_PROVIDER: "local" })).toThrow();
  });

  it("never allows AppArmor to be disabled in production", () => {
    expect(() =>
      loadConfig({
        ...env,
        NODE_ENV: "production",
        SANDBOX_APPARMOR_REQUIRED: "false",
      }),
    ).toThrow(/SANDBOX_APPARMOR_REQUIRED/);
    expect(
      loadConfig({
        ...env,
        NODE_ENV: "production",
        SANDBOX_APPARMOR_REQUIRED: "true",
      }).SANDBOX_APPARMOR_REQUIRED,
    ).toBe(true);
  });

  it("keeps the fail-closed provider when Docker is not selected", () => {
    const providerConfig = loadConfig({ NODE_ENV: "test" });
    const providers = buildSecurityProviders(providerConfig, log, "worker", { NODE_ENV: "test" });
    expect(providers.sandbox).not.toBeInstanceOf(DockerSandboxProvider);
  });
});
