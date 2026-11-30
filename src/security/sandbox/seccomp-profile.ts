import { createHash } from "node:crypto";
import { readFileSync, statSync } from "node:fs";
import { isAbsolute, resolve } from "node:path";
import { NotConfiguredError } from "../../core/errors.js";

/**
 * Trusted loading and structural validation for the worker's custom seccomp
 * profile.
 *
 * The profile path comes only from application configuration
 * (`SANDBOX_SECCOMP_PROFILE`), never from an LLM/tool request. The file is
 * read and validated at provider construction so a missing, malformed or
 * permissive profile fails startup instead of silently falling back to Docker's
 * default profile or `seccomp=unconfined`.
 */

const RESTRICTIVE_DEFAULT_ACTIONS = new Set([
  "SCMP_ACT_ERRNO",
  "SCMP_ACT_KILL",
  "SCMP_ACT_KILL_PROCESS",
  "SCMP_ACT_KILL_THREAD",
  "SCMP_ACT_TRAP",
]);

const RULE_ACTIONS = new Set([
  "SCMP_ACT_ALLOW",
  "SCMP_ACT_ERRNO",
  "SCMP_ACT_KILL",
  "SCMP_ACT_KILL_PROCESS",
  "SCMP_ACT_KILL_THREAD",
  "SCMP_ACT_TRAP",
]);

const ARG_OPS = new Set([
  "SCMP_CMP_EQ",
  "SCMP_CMP_NE",
  "SCMP_CMP_LT",
  "SCMP_CMP_LE",
  "SCMP_CMP_GT",
  "SCMP_CMP_GE",
  "SCMP_CMP_MASKED_EQ",
]);

const SYSCALL_NAME = /^[A-Za-z0-9_]+$/;
const ARCHITECTURE = /^SCMP_ARCH_[A-Z0-9_]+$/;
const CAPABILITY = /^CAP_[A-Z0-9_]+$/;

export interface SeccompArg {
  index: number;
  value: number;
  valueTwo?: number;
  op: string;
}

export interface SeccompFilter {
  arches?: string[];
  caps?: string[];
  minKernel?: string;
}

export interface SeccompRule {
  names: string[];
  action: string;
  errnoRet?: number;
  args?: SeccompArg[];
  includes?: SeccompFilter;
  excludes?: SeccompFilter;
  comment?: string;
}

export interface SeccompArchitecture {
  architecture: string;
  subArchitectures?: string[] | null;
}

export interface SeccompProfile {
  defaultAction: string;
  defaultErrnoRet?: number;
  archMap: SeccompArchitecture[];
  syscalls: SeccompRule[];
}

export interface LoadedSeccompProfile {
  /** Canonical absolute path passed to the Docker CLI. */
  path: string;
  /** SHA-256 of the exact bytes read, for logging/attestation. */
  sha256: string;
  profile: SeccompProfile;
}

function invalid(reason: string): never {
  throw new NotConfiguredError(`sandbox seccomp profile invalid: ${reason}`);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function isNonNegativeInteger(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0;
}

function validateStringArray(value: unknown, label: string): void {
  if (!Array.isArray(value) || value.length === 0) invalid(`${label} must be a non-empty array`);
  for (const entry of value) {
    if (typeof entry !== "string" || entry.length === 0) invalid(`${label} contains a non-string`);
  }
}

function validateFilter(value: unknown, label: string): void {
  if (value === undefined) return;
  if (!isRecord(value)) invalid(`${label} must be an object`);
  if (value.arches !== undefined) {
    validateStringArray(value.arches, `${label}.arches`);
    for (const arch of value.arches as string[]) {
      if (!/^[a-z0-9_]+$/.test(arch)) invalid(`${label}.arches contains an invalid architecture`);
    }
  }
  if (value.caps !== undefined) {
    validateStringArray(value.caps, `${label}.caps`);
    for (const cap of value.caps as string[]) {
      if (!CAPABILITY.test(cap)) invalid(`${label}.caps contains an invalid capability`);
    }
  }
  if (value.minKernel !== undefined && typeof value.minKernel !== "string") {
    invalid(`${label}.minKernel must be a string`);
  }
}

/**
 * Structural validation for a Docker/Moby seccomp profile. It intentionally
 * rejects `SCMP_ACT_LOG`, `SCMP_ACT_TRACE` and `SCMP_ACT_NOTIFY` outright: a
 * production worker profile must neither log-and-allow nor depend on an
 * external supervisor.
 */
export function validateSeccompProfile(value: unknown): asserts value is SeccompProfile {
  if (!isRecord(value)) invalid("root must be an object");

  if (typeof value.defaultAction !== "string") invalid("defaultAction is missing");
  if (value.defaultAction === "SCMP_ACT_ALLOW") invalid("defaultAction must not be SCMP_ACT_ALLOW");
  if (
    value.defaultAction === "SCMP_ACT_LOG" ||
    value.defaultAction === "SCMP_ACT_TRACE" ||
    value.defaultAction === "SCMP_ACT_NOTIFY"
  ) {
    invalid(`defaultAction '${value.defaultAction}' is not permitted`);
  }
  if (!RESTRICTIVE_DEFAULT_ACTIONS.has(value.defaultAction)) {
    invalid(`defaultAction '${value.defaultAction}' is not recognised`);
  }
  if (value.defaultErrnoRet !== undefined && !isNonNegativeInteger(value.defaultErrnoRet)) {
    invalid("defaultErrnoRet must be a non-negative integer");
  }

  if (!Array.isArray(value.archMap) || value.archMap.length === 0) {
    invalid("archMap must be a non-empty array");
  }
  for (const [index, entry] of value.archMap.entries()) {
    if (!isRecord(entry)) invalid(`archMap[${index}] must be an object`);
    if (typeof entry.architecture !== "string" || !ARCHITECTURE.test(entry.architecture)) {
      invalid(`archMap[${index}].architecture is invalid`);
    }
    if (entry.subArchitectures !== undefined && entry.subArchitectures !== null) {
      validateStringArray(entry.subArchitectures, `archMap[${index}].subArchitectures`);
    }
  }

  if (!Array.isArray(value.syscalls) || value.syscalls.length === 0) {
    invalid("syscalls must be a non-empty array");
  }
  const unconditionalAllow = new Set<string>();
  const conditionalAllow = new Set<string>();
  for (const [index, rule] of value.syscalls.entries()) {
    if (!isRecord(rule)) invalid(`syscalls[${index}] must be an object`);
    validateStringArray(rule.names, `syscalls[${index}].names`);
    const local = new Set<string>();
    for (const name of rule.names as string[]) {
      if (!SYSCALL_NAME.test(name)) invalid(`syscalls[${index}] has an invalid name`);
      if (local.has(name)) invalid(`syscalls[${index}] repeats '${name}'`);
      local.add(name);
    }
    if (typeof rule.action !== "string") invalid(`syscalls[${index}].action is missing`);
    if (!RULE_ACTIONS.has(rule.action)) {
      invalid(`syscalls[${index}] action '${rule.action}' is not permitted`);
    }
    if (rule.action === "SCMP_ACT_ALLOW" && rule.errnoRet !== undefined) {
      invalid(`syscalls[${index}] ALLOW must not carry errnoRet`);
    }
    if (rule.errnoRet !== undefined && !isNonNegativeInteger(rule.errnoRet)) {
      invalid(`syscalls[${index}].errnoRet must be a non-negative integer`);
    }
    if (rule.args !== undefined) {
      if (!Array.isArray(rule.args) || rule.args.length === 0) {
        invalid(`syscalls[${index}].args must be a non-empty array`);
      }
      for (const [argIndex, arg] of rule.args.entries()) {
        if (!isRecord(arg)) invalid(`syscalls[${index}].args[${argIndex}] must be an object`);
        if (!isNonNegativeInteger(arg.index) || arg.index > 5) {
          invalid(`syscalls[${index}].args[${argIndex}].index is invalid`);
        }
        if (!isNonNegativeInteger(arg.value)) {
          invalid(`syscalls[${index}].args[${argIndex}].value is invalid`);
        }
        if (arg.valueTwo !== undefined && !isNonNegativeInteger(arg.valueTwo)) {
          invalid(`syscalls[${index}].args[${argIndex}].valueTwo is invalid`);
        }
        if (typeof arg.op !== "string" || !ARG_OPS.has(arg.op)) {
          invalid(`syscalls[${index}].args[${argIndex}].op is invalid`);
        }
      }
    }
    validateFilter(rule.includes, `syscalls[${index}].includes`);
    validateFilter(rule.excludes, `syscalls[${index}].excludes`);
    if (rule.comment !== undefined && typeof rule.comment !== "string") {
      invalid(`syscalls[${index}].comment must be a string`);
    }

    if (rule.action === "SCMP_ACT_ALLOW") {
      const conditional =
        rule.args !== undefined || rule.includes !== undefined || rule.excludes !== undefined;
      if (conditional) {
        // Multiple conditional ALLOW rules for one syscall are valid (seccomp
        // ANDs args within a rule, so OR-like domains need separate rules).
        for (const name of rule.names as string[]) conditionalAllow.add(name);
      } else {
        for (const name of rule.names as string[]) {
          if (unconditionalAllow.has(name)) invalid(`duplicate ALLOW rule for '${name}'`);
          unconditionalAllow.add(name);
        }
      }
    }
  }

  // A syscall must not be simultaneously allowed unconditionally and under a
  // narrower condition; that makes the condition meaningless.
  for (const name of conditionalAllow) {
    if (unconditionalAllow.has(name)) {
      invalid(`'${name}' is allowed both unconditionally and conditionally`);
    }
  }
}

/**
 * Read, parse and validate the profile from trusted configuration.
 *
 * The returned absolute path is what the provider passes to
 * `--security-opt seccomp=<path>`. Docker CLI reads that file on the client
 * side and sends the compacted JSON to the daemon, which is required for
 * Docker Desktop (the daemon runs in a VM and cannot see host paths).
 */
export function loadSeccompProfile(configuredPath: string): LoadedSeccompProfile {
  if (typeof configuredPath !== "string" || configuredPath.trim().length === 0) {
    invalid("SANDBOX_SECCOMP_PROFILE is empty");
  }
  // eslint-disable-next-line no-control-regex
  if (/[\u0000\r\n]/.test(configuredPath)) {
    invalid("SANDBOX_SECCOMP_PROFILE contains a control character");
  }

  const absolute = isAbsolute(configuredPath) ? configuredPath : resolve(configuredPath);

  let stats;
  try {
    stats = statSync(absolute);
  } catch {
    invalid(`cannot read '${absolute}'`);
  }
  if (!stats.isFile()) invalid(`'${absolute}' is not a regular file`);

  let bytes: Buffer;
  try {
    bytes = readFileSync(absolute);
  } catch {
    invalid(`cannot read '${absolute}'`);
  }

  let value: unknown;
  try {
    value = JSON.parse(bytes.toString("utf8"));
  } catch {
    invalid(`'${absolute}' is not valid JSON`);
  }
  validateSeccompProfile(value);

  return {
    path: absolute,
    sha256: createHash("sha256").update(bytes).digest("hex"),
    profile: value,
  };
}
