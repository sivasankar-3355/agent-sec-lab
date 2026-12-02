import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { NotConfiguredError } from "../../src/core/errors.js";
import { loadAppArmorProfile } from "../../src/security/sandbox/apparmor-profile.js";

const profilePath = fileURLToPath(
  new URL("../../sandbox/http-worker/apparmor/http-snapshot-worker", import.meta.url),
);

async function profileText(): Promise<string> {
  return readFile(profilePath, "utf8");
}

async function loadMutated(mutator: (text: string) => string): Promise<ReturnType<typeof loadAppArmorProfile>> {
  const root = await mkdtemp(join(tmpdir(), "agentslab-apparmor-unit-"));
  try {
    const path = join(root, "profile");
    await writeFile(path, mutator(await profileText()));
    return loadAppArmorProfile(path, "http-snapshot-worker");
  } finally {
    await rm(root, { recursive: true, force: true });
  }
}

describe("AppArmor worker profile", () => {
  it("loads the checked-in profile with the trusted name and a content hash", () => {
    const loaded = loadAppArmorProfile(profilePath, "http-snapshot-worker");
    expect(loaded.name).toBe("http-snapshot-worker");
    expect(loaded.path).toBe(profilePath);
    expect(loaded.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(loaded.policy).toContain("profile http-snapshot-worker");
    expect(loaded.policy).toContain("deny capability,");
    expect(loaded.policy).toContain("/usr/local/bin/node rix,");
    expect(loaded.policy).toContain("/app/** r,");
    expect(loaded.policy).toContain("/etc/ssl/certs/** r,");
    expect(loaded.policy).toContain("network inet stream,");
  });

  it("has a single enforce-mode profile declaration", () => {
    const loaded = loadAppArmorProfile(profilePath, "http-snapshot-worker");
    expect(loaded.policy.match(/^\s*profile\s+/gm)).toHaveLength(1);
    expect(loaded.policy).toContain("flags=(attach_disconnected,mediate_deleted)");
    expect(loaded.policy).not.toContain("complain");
    expect(loaded.policy).not.toContain("unconfined");
  });

  it("never grants blanket file, network or capability access or a /** rule", () => {
    const loaded = loadAppArmorProfile(profilePath, "http-snapshot-worker");
    expect(loaded.policy).not.toMatch(/^\s*(?:allow\s+)?file\s*,/m);
    expect(loaded.policy).not.toMatch(/^\s*(?:allow\s+)?network\s*,/m);
    expect(loaded.policy).not.toMatch(/^\s*(?:allow\s+)?capability\s*,/m);
    expect(loaded.policy).not.toMatch(/^\s*(?:allow\s+)?\/\*\*\s/m);
  });

  it("allows only inheriting execution and no shell or app-tree execution", () => {
    const loaded = loadAppArmorProfile(profilePath, "http-snapshot-worker");
    const allowLines = loaded.policy
      .split("\n")
      .filter((line) => !/^\s*deny\b/.test(line));
    for (const line of allowLines) {
      expect(line).not.toMatch(/\b(?:px|Px|cx|Cx|ux|Ux|pix|Pix|cix|Cix|uix|Uix)\b/);
    }
    for (const line of allowLines) {
      const rule = /^\s*(?:allow\s+)?(\S+)\s+([^,]+),?\s*$/.exec(line);
      if (rule !== null && rule[1]!.startsWith("/app")) {
        expect(rule[2]).not.toContain("x");
      }
    }
    expect(loaded.policy).toContain("deny /bin/** x,");
    expect(loaded.policy).toContain("deny /usr/bin/** x,");
    expect(loaded.policy).toContain("deny /app/** wklx,");
  });

  it("denies capabilities, mount, ptrace and sensitive host paths", () => {
    const loaded = loadAppArmorProfile(profilePath, "http-snapshot-worker");
    for (const rule of [
      "deny capability,",
      "deny mount,",
      "deny umount,",
      "deny pivot_root,",
      "deny ptrace,",
      "deny /root/** rwklx,",
      "deny /etc/shadow rwklx,",
      "deny /proc/sys/** rwklx,",
      "deny /sys/kernel/** rwklx,",
      "deny /run/docker.sock rwklx,",
    ]) {
      expect(loaded.policy).toContain(rule);
    }
    expect(loaded.policy).not.toMatch(/^\s*(?:allow\s+)?\/etc\/hostname\s+/m);
  });

  it("keeps the enforcement probe path denied", async () => {
    await expect(
      loadMutated((text) => text.replace("  /etc/hosts r,", "  /etc/hosts r,\n  /etc/hostname r,")),
    ).rejects.toBeInstanceOf(NotConfiguredError);
  });

  it("rejects a missing, empty or non-file profile", async () => {
    expect(() => loadAppArmorProfile(join(tmpdir(), "missing-apparmor-profile"), "http-snapshot-worker")).toThrow(
      NotConfiguredError,
    );
    expect(() => loadAppArmorProfile("", "http-snapshot-worker")).toThrow(NotConfiguredError);
    expect(() => loadAppArmorProfile(profilePath, "../bad")).toThrow(NotConfiguredError);

    const root = await mkdtemp(join(tmpdir(), "agentslab-apparmor-empty-"));
    try {
      const empty = join(root, "empty");
      await writeFile(empty, "");
      expect(() => loadAppArmorProfile(empty, "http-snapshot-worker")).toThrow(NotConfiguredError);
      expect(() => loadAppArmorProfile(root, "http-snapshot-worker")).toThrow(NotConfiguredError);
    } finally {
      await rm(root, { recursive: true, force: true });
    }
  });

  it("rejects a name mismatch and a missing profile declaration", async () => {
    await expect(loadMutated((text) => text.replace("profile http-snapshot-worker", "profile other"))).rejects.toThrow(
      /does not match/,
    );
    await expect(loadMutated((text) => text.replace(/profile http-snapshot-worker[^\n]*\n/, ""))).rejects.toThrow(
      /no profile declaration/,
    );
  });

  it("rejects complain mode, unconfined and unsafe execution transitions", async () => {
    await expect(
      loadMutated((text) =>
        text.replace("flags=(attach_disconnected,mediate_deleted)", "flags=(attach_disconnected,mediate_deleted,complain)"),
      ),
    ).rejects.toThrow(/complain/);
    await expect(
      loadMutated((text) => text.replace("  deny capability,", "  deny capability,\n  unconfined,")),
    ).rejects.toThrow(/unconfined/);
    await expect(
      loadMutated((text) => text.replace("  deny capability,", "  deny capability,\n  /bin/sh ux,")),
    ).rejects.toThrow(/unsafe execution mode/);
    await expect(
      loadMutated((text) => text.replace("  deny capability,", "  deny capability,\n  /app/x px -> other,")),
    ).rejects.toThrow(/unsafe execution mode/);
    await expect(
      loadMutated((text) => text.replace("  /app/** r,", "  /app/** r,\n  /app/worker.js rix,")),
    ).rejects.toThrow(/application tree must not be executable/);
  });

  it("rejects blanket and broad rule forms", async () => {
    for (const addition of ["  file,", "  network,", "  capability,", "  /** rwklx,"]) {
      await expect(
        loadMutated((text) => text.replace("  deny capability,", `  deny capability,\n${addition}`)),
      ).rejects.toBeInstanceOf(NotConfiguredError);
    }
  });

  it("requires the explicit capability deny and the worker runtime rules", async () => {
    await expect(loadMutated((text) => text.replace("  deny capability,", ""))).rejects.toThrow(
      /deny all capabilities/,
    );
    await expect(loadMutated((text) => text.replace("  /usr/local/bin/node rix,", ""))).rejects.toThrow(
      /Node binary/,
    );
    await expect(loadMutated((text) => text.replace("  /app/** r,", ""))).rejects.toThrow(
      /application tree/,
    );
    await expect(loadMutated((text) => text.replace("  /etc/ssl/certs/** r,", ""))).rejects.toThrow(
      /CA bundle/,
    );
    await expect(loadMutated((text) => text.replace("  network inet stream,", ""))).rejects.toThrow(
      /TCP for the egress proxy/,
    );
  });

  it("requires the container-safe flags", async () => {
    await expect(
      loadMutated((text) => text.replace(",mediate_deleted", "")),
    ).rejects.toThrow(/mediate_deleted/);
    await expect(
      loadMutated((text) => text.replace("attach_disconnected,", "")),
    ).rejects.toThrow(/attach_disconnected/);
  });
});
