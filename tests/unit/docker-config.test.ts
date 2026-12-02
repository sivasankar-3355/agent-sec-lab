import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

/**
 * Static configuration tests for the container/network boundary.
 *
 * They cannot prove that a Docker daemon enforces the settings; they prevent
 * the checked-in configuration from silently losing required controls.
 */

function read(relative: string): string {
  return readFileSync(fileURLToPath(new URL(`../../${relative}`, import.meta.url)), "utf8");
}

function serviceBlock(compose: string, name: string): string {
  const lines = compose.split("\n");
  const start = lines.findIndex((line) => line === `  ${name}:`);
  if (start < 0) throw new Error(`service '${name}' not found`);
  const block: string[] = [];
  for (let index = start + 1; index < lines.length; index += 1) {
    const line = lines[index]!;
    if (line.trim() === "") {
      block.push(line);
      continue;
    }
    if (!line.startsWith("    ")) break;
    block.push(line);
  }
  return block.join("\n");
}

const workerDockerfile = read("sandbox/http-worker/Dockerfile");
const proxyDockerfile = read("sandbox/egress-proxy/Dockerfile");
const compose = read("deploy/compose.yaml");
const dockerignore = read(".dockerignore");
const apparmorProfile = read("sandbox/http-worker/apparmor/http-snapshot-worker");
const dockerProvider = read("src/security/sandbox/docker-provider.ts");

describe("HTTP worker image", () => {
  it("uses a pinned, maintained Node 22 Alpine base in a multi-stage build", () => {
    expect(workerDockerfile).toMatch(/ARG NODE_IMAGE=node:22\.20\.0-alpine3\.21/);
    expect(workerDockerfile.match(/^FROM /gm)).toHaveLength(2);
    expect(workerDockerfile).toContain("AS build");
    expect(workerDockerfile).toContain("AS runtime");
  });

  it("runs as a dedicated non-root user with a fixed entrypoint", () => {
    expect(workerDockerfile).toContain("adduser -S -D -H -u 10001");
    expect(workerDockerfile).toContain("USER 10001:10001");
    expect(workerDockerfile).toContain(
      'ENTRYPOINT ["node", "dist-worker/sandbox/http-worker/src/index.js"]',
    );
    expect(workerDockerfile).not.toContain("--privileged");
    expect(workerDockerfile).not.toContain("docker.sock");
  });

  it("does not copy application sources, secrets or a package manager into runtime", () => {
    const runtime = workerDockerfile.slice(workerDockerfile.indexOf("AS runtime"));
    expect(runtime).not.toContain("COPY --from=build /app/src");
    expect(runtime).not.toContain("COPY . .");
    expect(runtime).not.toMatch(/COPY .*\.env/);
    expect(runtime).not.toContain("pnpm install");
    expect(runtime).not.toContain("corepack");
    expect(runtime).not.toContain("apk add");
    expect(runtime).not.toContain("apt-get");
  });

  it("keeps the one-shot lifecycle explicit", () => {
    expect(workerDockerfile.toLowerCase()).toContain("one-shot");
    expect(workerDockerfile).not.toMatch(/^HEALTHCHECK/m);
  });

  it("pins pnpm explicitly instead of relying on a broken corepack shim", () => {
    for (const dockerfile of [workerDockerfile, proxyDockerfile]) {
      expect(dockerfile).toContain("ARG PNPM_VERSION=12.21.0");
      expect(dockerfile).toContain('npm install -g "pnpm@${PNPM_VERSION}"');
      expect(dockerfile).not.toContain("corepack enable");
    }
  });

  it("never disables seccomp in the checked-in configuration", () => {
    expect(workerDockerfile).not.toContain("seccomp=unconfined");
    expect(proxyDockerfile).not.toContain("seccomp=unconfined");
    expect(compose).not.toContain("seccomp=unconfined");
  });

  it("ships an enforce-mode AppArmor profile and never uses unconfined", () => {
    const policy = apparmorProfile
      .split("\n")
      .map((line) => {
        const index = line.indexOf("#");
        return index < 0 ? line : line.slice(0, index);
      })
      .join("\n");
    expect(policy).toContain("profile http-snapshot-worker flags=(attach_disconnected,mediate_deleted)");
    expect(policy).not.toContain("flags=(complain");
    expect(policy).not.toContain("unconfined");
    expect(policy).toContain("deny capability,");
    expect(policy).toContain("/usr/local/bin/node rix,");
    expect(policy).toContain("deny /app/** wklx,");
    expect(policy).toContain("deny /etc/shadow rwklx,");
    expect(policy).not.toMatch(/^\s*(?:allow\s+)?file\s*,/m);
    expect(policy).not.toMatch(/^\s*(?:allow\s+)?network\s*,/m);

    expect(dockerProvider).toContain("apparmor=${this.appArmor.name}");
    expect(dockerProvider).not.toContain("apparmor=unconfined");
    expect(compose).not.toContain("apparmor=unconfined");
  });
});

describe("egress proxy image", () => {
  it("runs as a dedicated non-root user without a shell runtime", () => {
    expect(proxyDockerfile).toMatch(/ARG NODE_IMAGE=node:22\.20\.0-alpine3\.21/);
    expect(proxyDockerfile).toContain("adduser -S -D -H -u 10002");
    expect(proxyDockerfile).toContain("USER 10002:10002");
    expect(proxyDockerfile).toContain("EXPOSE 3128");
    expect(proxyDockerfile).not.toContain("docker.sock");
    expect(proxyDockerfile).not.toContain("--privileged");
    expect(proxyDockerfile).toContain("HEALTHCHECK");
  });
});

describe("sandbox network topology", () => {
  it("marks the worker network internal and gives the proxy a separate egress network", () => {
    expect(compose).toContain("sandbox-worker-net:");
    expect(compose).toContain("internal: true");
    expect(compose).toContain("sandbox-egress-net:");

    const workerNetwork = compose.slice(
      compose.indexOf("sandbox-worker-net:"),
      compose.indexOf("sandbox-egress-net:"),
    );
    expect(workerNetwork).toContain("internal: true");
  });

  it("attaches the proxy to both networks and publishes no host ports", () => {
    const proxy = serviceBlock(compose, "sandbox-egress-proxy");
    expect(proxy).toContain("- sandbox-worker-net");
    expect(proxy).toContain("- sandbox-egress-net");
    expect(proxy).toContain("expose:");
    expect(proxy).not.toContain("ports:");
    expect(proxy).not.toContain("volumes:");
    expect(proxy).not.toContain("network_mode");
  });

  it("applies least-privilege runtime controls to the proxy", () => {
    const proxy = serviceBlock(compose, "sandbox-egress-proxy");
    expect(proxy).toContain("read_only: true");
    expect(proxy).toContain('cap_drop: ["ALL"]');
    expect(proxy).toContain('security_opt: ["no-new-privileges:true"]');
    expect(proxy).toContain("pids_limit: 64");
    expect(proxy).toContain("mem_limit: 128m");
    expect(proxy).toContain("cpus: 0.5");
    expect(proxy).toContain("init: true");
    expect(proxy).toContain("SANDBOX_EGRESS_AUTH_SECRET");
    expect(proxy).toContain(":?");
  });

  it("never exposes the Docker socket, host networking or privileged mode", () => {
    expect(compose).not.toMatch(/^\s*-\s+\/var\/run\/docker\.sock/m);
    expect(compose).not.toMatch(/source:\s*\/var\/run\/docker\.sock/);
    expect(compose).not.toContain("network_mode: host");
    expect(compose).not.toContain("privileged: true");
    expect(compose).not.toContain("pid: host");
    expect(compose).toContain("name: agent-sec-lab-dev");
  });

  it("does not attach the proxy to the application/store network", () => {
    const proxy = serviceBlock(compose, "sandbox-egress-proxy");
    expect(proxy).not.toContain("default");
    expect(proxy).toContain("sandbox-worker-net");
    expect(proxy).toContain("sandbox-egress-net");
  });
});

describe("build context hygiene", () => {
  it("keeps secrets, VCS history, tests and build output out of images", () => {
    for (const entry of [".env", "node_modules", "tests", ".git", "dist", "coverage"]) {
      expect(dockerignore.split("\n")).toContain(entry);
    }
    expect(dockerignore).not.toContain("!*.env");
  });
});
