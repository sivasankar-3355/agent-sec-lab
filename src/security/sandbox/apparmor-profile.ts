import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { NotConfiguredError } from "../../core/errors.js";

/**
 * Trusted loading and structural validation for the worker's custom AppArmor
 * profile.
 *
 * Docker does not accept a profile file path. The operator loads the profile
 * into the host kernel with `apparmor_parser`, and Docker receives only the
 * loaded profile name:
 *
 *   --security-opt apparmor=http-snapshot-worker
 *
 * This module validates the checked-in artifact at provider startup so a
 * missing, malformed, permissive or complain-mode profile fails closed. The
 * profile name and file path come only from application configuration, never
 * from an LLM/tool request.
 *
 * Kernel-level evidence is collected separately by the provider's enforcement
 * probe: it starts the worker image under the profile and requires a read of a
 * path that the profile denies to return EACCES. That distinguishes enforce
 * mode from complain mode and from a host without AppArmor.
 */

const PROFILE_NAME = /^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$/;
const MAX_PROFILE_BYTES = 128 * 1024;
const ALLOWED_FLAGS = new Set(["attach_disconnected", "mediate_deleted"]);

export interface LoadedAppArmorProfile {
  /** Loaded profile name passed to `--security-opt apparmor=<name>`. */
  name: string;
  /** Canonical absolute path of the checked-in profile artifact. */
  path: string;
  /** SHA-256 of the exact bytes read, for logging/attestation. */
  sha256: string;
  /** Profile text with comments removed, used for structural checks. */
  policy: string;
}

function invalid(reason: string): never {
  throw new NotConfiguredError(`sandbox AppArmor profile invalid: ${reason}`);
}

function stripComments(text: string): string {
  return text
    .split("\n")
    .map((line) => {
      const hash = line.indexOf("#");
      return hash < 0 ? line : line.slice(0, hash);
    })
    .join("\n");
}

function parseProfileDeclaration(text: string): { name: string; flags: Set<string> } {
  const declarations = [...text.matchAll(/^\s*profile\s+([A-Za-z0-9_.-]+)([^\n{]*)\{/gm)];
  if (declarations.length === 0) invalid("no profile declaration found");
  if (declarations.length > 1) invalid("multiple profile declarations found");

  const match = declarations[0]!;
  const name = match[1]!;
  const modifiers = match[2] ?? "";
  const flags = new Set<string>();
  const flagsMatch = /flags\s*=\s*\(([^)]*)\)/.exec(modifiers);
  if (flagsMatch !== null) {
    for (const flag of flagsMatch[1]!.split(/[,\s]+/).filter(Boolean)) {
      flags.add(flag);
    }
  }
  if (!/^\s*(?:flags\s*=\s*\([^)]*\)\s*)?$/.test(modifiers)) {
    invalid("unrecognised profile declaration modifiers");
  }
  return { name, flags };
}

function validatePolicy(text: string, expectedName: string): void {
  if (text.includes("\u0000")) invalid("profile contains a NUL byte");
  if (/\bunconfined\b/.test(text)) invalid("profile references unconfined mode");
  if (/\bcomplain\b/.test(text)) invalid("profile references complain mode");

  const declaration = parseProfileDeclaration(text);
  if (declaration.name !== expectedName) {
    invalid(`profile name '${declaration.name}' does not match '${expectedName}'`);
  }
  for (const flag of declaration.flags) {
    if (!ALLOWED_FLAGS.has(flag)) {
      invalid(`profile flag '${flag}' is not permitted`);
    }
  }
  if (!declaration.flags.has("attach_disconnected")) {
    invalid("profile must use attach_disconnected");
  }
  if (!declaration.flags.has("mediate_deleted")) {
    invalid("profile must use mediate_deleted");
  }

  // Reject blanket permissions. A production worker profile must enumerate its
  // filesystem and network access instead of using AppArmor's `file`, `network`
  // or `capability` wildcards.
  if (/^\s*(?:allow\s+)?file\s*,/m.test(text)) invalid("blanket 'file,' rule is not permitted");
  if (/^\s*(?:allow\s+)?network\s*,/m.test(text)) invalid("blanket 'network,' rule is not permitted");
  if (/^\s*(?:allow\s+)?capability\s*,/m.test(text)) {
    invalid("blanket 'capability,' rule is not permitted");
  }
  if (/^\s*(?:allow\s+)?\/\*\*\s/m.test(text)) {
    invalid("blanket '/**' rule is not permitted");
  }
  if (/\bchange_profile\b/.test(text)) invalid("profile transitions are not permitted");

  // Only `ix` execution is allowed. px/Px/cx/Cx/ux/Ux can transition to a
  // different profile or to unconfined execution.
  const executableLines = text
    .split("\n")
    .filter((line) => !/^\s*deny\b/.test(line));
  for (const line of executableLines) {
    if (/\b(?:px|Px|cx|Cx|ux|Ux|pix|Pix|cix|Cix|uix|Uix)\b/.test(line)) {
      invalid(`unsafe execution mode in rule: ${line.trim()}`);
    }
  }

  // The application tree is data, never a program directory.
  for (const line of executableLines) {
    const rule = /^\s*(?:allow\s+)?(\S+)\s+([^,]+),?\s*$/.exec(line);
    if (rule !== null && rule[1]!.startsWith("/app") && rule[2]!.includes("x")) {
      invalid(`application tree must not be executable: ${line.trim()}`);
    }
  }

  if (!/^\s*deny\s+capability\s*,/m.test(text)) {
    invalid("profile must explicitly deny all capabilities");
  }
  if (!/^\s*\/usr\/local\/bin\/node\s+rix\s*,/m.test(text)) {
    invalid("profile must allow only the Node binary with 'rix'");
  }
  if (!/^\s*\/app\/\*\*\s+r\s*,/m.test(text)) {
    invalid("profile must allow read-only access to the application tree");
  }
  if (!/^\s*\/etc\/ssl\/certs\/\*\*\s+r\s*,/m.test(text)) {
    invalid("profile must allow read-only access to the CA bundle");
  }
  if (!/^\s*network\s+inet\s+stream\s*,/m.test(text)) {
    invalid("profile must allow TCP for the egress proxy");
  }

  // The provider's enforcement probe depends on this path being denied.
  if (/^\s*(?:allow\s+)?\/etc\/hostname\s+/m.test(text)) {
    invalid("/etc/hostname must remain denied for the enforcement probe");
  }
}

/**
 * Read and validate the profile from trusted configuration.
 *
 * The returned absolute path is for auditing and for operators who load the
 * profile. Docker receives only `name`; Docker never reads this file itself.
 */
export function loadAppArmorProfile(
  configuredPath: string,
  expectedName: string,
): LoadedAppArmorProfile {
  if (typeof expectedName !== "string" || !PROFILE_NAME.test(expectedName)) {
    invalid("SANDBOX_APPARMOR_PROFILE is not a valid profile name");
  }
  if (typeof configuredPath !== "string" || configuredPath.trim().length === 0) {
    invalid("SANDBOX_APPARMOR_PROFILE_FILE is empty");
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000\r\n]/.test(configuredPath)) {
    invalid("SANDBOX_APPARMOR_PROFILE_FILE contains a control character");
  }

  const absolute = isAbsolute(configuredPath) ? configuredPath : resolve(configuredPath);
  let stats;
  try {
    stats = statSync(absolute);
  } catch {
    invalid(`cannot read '${absolute}'`);
  }
  if (!stats.isFile()) invalid(`'${absolute}' is not a regular file`);
  if (stats.size === 0) invalid(`'${absolute}' is empty`);
  if (stats.size > MAX_PROFILE_BYTES) invalid(`'${absolute}' exceeds the size limit`);

  let bytes: Buffer;
  try {
    bytes = readFileSync(absolute);
  } catch {
    invalid(`cannot read '${absolute}'`);
  }

  const raw = bytes.toString("utf8");
  const policy = stripComments(raw);
  validatePolicy(policy, expectedName);

  return {
    name: expectedName,
    path: absolute,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    policy,
  };
}
