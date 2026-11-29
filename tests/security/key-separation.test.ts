import { generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { loadConfig } from "../../src/core/config.js";
import { createLogger } from "../../src/core/logger.js";
import { buildSecurityProviders } from "../../src/security/build.js";
import {
  EnvSecretProvider,
  requireSecrets,
  secretNamesForRole,
} from "../../src/security/secrets.js";
import { WORKLOAD_BOOTSTRAP_SECRETS } from "../../src/security/audience.js";

const log = createLogger("silent", false);

function keys(): { privateKey: string; publicKey: string } {
  return generateKeyPairSync("rsa", {
    modulusLength: 2048,
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
}

describe("process-role signing-key isolation", () => {
  it("lets only the STS role load the signing key", () => {
    const { privateKey, publicKey } = keys();
    const config = loadConfig({
      NODE_ENV: "test",
      STS_PRIVATE_KEY: privateKey,
      STS_PUBLIC_KEY: publicKey,
    });
    const sts = buildSecurityProviders(config, log, "sts");
    expect(sts.tokenIssuer).toBeDefined();
    expect(sts.userAuth).toBeUndefined();

    for (const role of ["api", "orchestrator", "worker"] as const) {
      expect(() => buildSecurityProviders(config, log, role)).toThrow(/must not load STS_PRIVATE_KEY/);
    }
  });

  it("allows the gateway to load USER_JWT_SECRET but not the STS/worker roles", () => {
    const { publicKey } = keys();
    const config = loadConfig({
      NODE_ENV: "test",
      USER_JWT_SECRET: "gateway-only-secret",
      STS_PUBLIC_KEY: publicKey,
    });
    const api = buildSecurityProviders(config, log, "api");
    expect(api.userAuth).toBeDefined();
    expect(api.tokenIssuer).toBeUndefined();

    for (const role of ["orchestrator", "worker"] as const) {
      expect(() => buildSecurityProviders(config, log, role)).toThrow(/must not load USER_JWT_SECRET/);
    }

    const { privateKey } = keys();
    const stsConfig = loadConfig({
      NODE_ENV: "test",
      STS_PRIVATE_KEY: privateKey,
      STS_PUBLIC_KEY: publicKey,
      USER_JWT_SECRET: "gateway-only-secret",
    });
    expect(() => buildSecurityProviders(stsConfig, log, "sts")).toThrow(/must not load USER_JWT_SECRET/);
  });

  it("requires a signing key in the STS role", () => {
    const { publicKey } = keys();
    const config = loadConfig({ NODE_ENV: "test", STS_PUBLIC_KEY: publicKey });
    expect(() => buildSecurityProviders(config, log, "sts")).toThrow(/requires STS_PRIVATE_KEY/);
  });

  it("gives workers a verifier but no issuer and no user auth", () => {
    const { publicKey } = keys();
    const config = loadConfig({ NODE_ENV: "test", STS_PUBLIC_KEY: publicKey });
    const worker = buildSecurityProviders(config, log, "worker");
    expect(worker.authn).toBeDefined();
    expect(worker.tokenIssuer).toBeUndefined();
    expect(worker.userAuth).toBeUndefined();
  });

  it("rejects a PROCESS_ROLE that disagrees with the code-declared role", () => {
    const config = loadConfig({ NODE_ENV: "test", PROCESS_ROLE: "worker" });
    expect(() => buildSecurityProviders(config, log, "api")).toThrow(/does not match/);
  });
});

describe("EnvSecretProvider", () => {
  const env = {
    WORKLOAD_BOOTSTRAP_GATEWAY: "gateway-secret",
    WORKLOAD_BOOTSTRAP_ORCHESTRATOR: "orchestrator-secret",
    WORKLOAD_BOOTSTRAP_RECON: "",
  };

  it("maps each role to only its permitted credential names", () => {
    expect(secretNamesForRole("api")).toEqual([WORKLOAD_BOOTSTRAP_SECRETS.gateway]);
    expect(secretNamesForRole("orchestrator")).toEqual([WORKLOAD_BOOTSTRAP_SECRETS.orchestrator]);
    expect(secretNamesForRole("worker")).toEqual([]);
    expect(secretNamesForRole("sts")).toEqual([
      WORKLOAD_BOOTSTRAP_SECRETS.gateway,
      WORKLOAD_BOOTSTRAP_SECRETS.orchestrator,
      WORKLOAD_BOOTSTRAP_SECRETS.recon,
      WORKLOAD_BOOTSTRAP_SECRETS.knowledge,
      WORKLOAD_BOOTSTRAP_SECRETS.report,
    ]);
  });

  it("returns an allowed configured secret", async () => {
    const provider = new EnvSecretProvider(env, secretNamesForRole("api"));
    await expect(provider.get(WORKLOAD_BOOTSTRAP_SECRETS.gateway)).resolves.toEqual({
      name: WORKLOAD_BOOTSTRAP_SECRETS.gateway,
      value: "gateway-secret",
    });
  });

  it("refuses a secret outside the role's allowlist", async () => {
    const provider = new EnvSecretProvider(env, secretNamesForRole("api"));
    await expect(provider.get(WORKLOAD_BOOTSTRAP_SECRETS.orchestrator)).rejects.toMatchObject({
      code: "not_configured",
    });
  });

  it("never substitutes a missing or empty secret", async () => {
    const provider = new EnvSecretProvider(env, secretNamesForRole("sts"));
    await expect(provider.get(WORKLOAD_BOOTSTRAP_SECRETS.recon)).rejects.toMatchObject({
      code: "not_configured",
    });
    await expect(provider.get(WORKLOAD_BOOTSTRAP_SECRETS.knowledge)).rejects.toMatchObject({
      code: "not_configured",
    });
  });

  it("validates required secrets at startup", async () => {
    const provider = new EnvSecretProvider(env, secretNamesForRole("sts"));
    await expect(
      requireSecrets(provider, [
        WORKLOAD_BOOTSTRAP_SECRETS.gateway,
        WORKLOAD_BOOTSTRAP_SECRETS.orchestrator,
      ]),
    ).resolves.toBeUndefined();
    await expect(
      requireSecrets(provider, [WORKLOAD_BOOTSTRAP_SECRETS.recon]),
    ).rejects.toMatchObject({ code: "not_configured" });
  });
});
