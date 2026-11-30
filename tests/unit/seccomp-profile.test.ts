import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import { NotConfiguredError } from "../../src/core/errors.js";
import {
  loadSeccompProfile,
  validateSeccompProfile,
  type SeccompProfile,
} from "../../src/security/sandbox/seccomp-profile.js";

const projectRoot = fileURLToPath(new URL("../..", import.meta.url));
const seccompDir = join(projectRoot, "sandbox/http-worker/seccomp");
const profilePath = join(seccompDir, "worker-seccomp.json");
const baselinePath = join(seccompDir, "baseline-moby-seccomp-v0.1.0.json");
const generatorPath = join(seccompDir, "generate.mjs");

function readProfile(): SeccompProfile {
  return JSON.parse(readFileSync(profilePath, "utf8")) as SeccompProfile;
}

function allowedNames(profile: SeccompProfile): Set<string> {
  const names = new Set<string>();
  for (const rule of profile.syscalls) {
    if (rule.action === "SCMP_ACT_ALLOW") {
      for (const name of rule.names) names.add(name);
    }
  }
  return names;
}

const REQUIRED_NODE_SYSCALLS = [
  // Node/V8 startup, memory and threads
  "arch_prctl",
  "brk",
  "clone",
  "exit_group",
  "futex",
  "getrandom",
  "madvise",
  "membarrier",
  "mmap",
  "mprotect",
  "mremap",
  "munmap",
  "prctl",
  "rseq",
  "set_robust_list",
  "set_tid_address",
  // libc/loader and file reads (CA bundle, modules)
  "access",
  "close",
  "faccessat",
  "fstat",
  "getdents64",
  "lstat",
  "newfstatat",
  "open",
  "openat",
  "openat2",
  "read",
  "readlinkat",
  "statx",
  // stdin/stdout/stderr and event loop
  "dup",
  "dup2",
  "dup3",
  "epoll_create1",
  "epoll_ctl",
  "epoll_pwait",
  "eventfd2",
  "fcntl",
  "ioctl",
  "nanosleep",
  "pipe2",
  "poll",
  "ppoll",
  "timerfd_create",
  "write",
  "writev",
  // proxy connection, DNS for the proxy host and socket data flow
  // musl's resolver binds a UDP socket to an ephemeral source port.
  "bind",
  "connect",
  "getpeername",
  "getsockname",
  "getsockopt",
  "recvfrom",
  "recvmsg",
  "sendmsg",
  "sendto",
  "setsockopt",
  "shutdown",
  "socket",
  "socketpair",
  // signals
  "kill",
  "rt_sigaction",
  "rt_sigprocmask",
  "rt_sigreturn",
  "rt_sigtimedwait",
  "sigaltstack",
  "tgkill",
  "tkill",
  // container init (tini from --init) and process lifecycle
  "execve",
  "exit",
  "fork",
  "getpid",
  "setsid",
  "setpgid",
  "wait4",
  "waitid",
  "waitpid",
];

const REMOVED_SYSCALLS = [
  // filesystem mutation and sync
  "chmod",
  "fchmod",
  "fchmodat",
  "chown",
  "fchown",
  "fchownat",
  "lchown",
  "creat",
  "link",
  "linkat",
  "symlink",
  "symlinkat",
  "mkdir",
  "mkdirat",
  "mknod",
  "mknodat",
  "rename",
  "renameat",
  "renameat2",
  "rmdir",
  "unlink",
  "unlinkat",
  "truncate",
  "truncate64",
  "ftruncate",
  "ftruncate64",
  "fallocate",
  "utime",
  "utimes",
  "utimensat",
  "futimesat",
  "umask",
  "sync",
  "syncfs",
  "sync_file_range",
  "fsync",
  "fdatasync",
  "msync",
  "readahead",
  "fadvise64",
  "copy_file_range",
  "sendfile",
  "splice",
  "tee",
  "vmsplice",
  "flock",
  "inotify_init1",
  "fanotify_mark",
  "getxattr",
  "setxattr",
  "open_by_handle_at",
  "name_to_handle_at",
  "lookup_dcookie",
  // privileged kernel interfaces
  "mount",
  "umount",
  "umount2",
  "mount_setattr",
  "move_mount",
  "open_tree",
  "fsconfig",
  "fsmount",
  "fsopen",
  "fspick",
  "setns",
  "unshare",
  "chroot",
  "reboot",
  "init_module",
  "finit_module",
  "delete_module",
  "bpf",
  "perf_event_open",
  "ptrace",
  "process_vm_readv",
  "process_vm_writev",
  "kcmp",
  "pidfd_open",
  "pidfd_send_signal",
  "pidfd_getfd",
  "process_madvise",
  "process_mrelease",
  "seccomp",
  "landlock_create_ruleset",
  "landlock_add_rule",
  "landlock_restrict_self",
  "personality",
  "modify_ldt",
  // identity, capabilities, scheduling and clocks
  "setuid",
  "setgid",
  "setreuid",
  "setregid",
  "setresuid",
  "setresgid",
  "setgroups",
  "capset",
  "capget",
  "setpriority",
  "setrlimit",
  "sched_setaffinity",
  "sched_setscheduler",
  "sethostname",
  "setdomainname",
  "settimeofday",
  "stime",
  "clock_settime",
  "adjtimex",
  "clock_adjtime",
  // IPC, AIO and listener-only networking
  "ipc",
  "msgget",
  "semget",
  "shmget",
  "mq_open",
  "io_setup",
  "io_submit",
  "socketcall",
  "listen",
  "accept",
  "accept4",
  "sendmmsg",
  "recvmmsg",
  // unused timers/signal queueing and memory interfaces
  "alarm",
  "pause",
  "timer_create",
  "timer_settime",
  "getitimer",
  "setitimer",
  "rt_sigqueueinfo",
  "rt_tgsigqueueinfo",
  "rt_sigsuspend",
  "remap_file_pages",
  "mincore",
  "memfd_secret",
  "map_shadow_stack",
  "mseal",
  "pkey_alloc",
  "pkey_free",
  "pkey_mprotect",
  "vfork",
  "execveat",
  "cachestat",
  "statmount",
  "listmount",
  "uretprobe",
  "getxattrat",
  "listxattrat",
  "setxattrat",
  "removexattrat",
];

describe("worker seccomp profile structure", () => {
  it("is valid JSON with a restrictive default and expected architectures", () => {
    const profile = readProfile();
    expect(profile.defaultAction).toBe("SCMP_ACT_ERRNO");
    expect(profile.defaultErrnoRet).toBe(1);
    expect(profile.archMap).toEqual([
      { architecture: "SCMP_ARCH_X86_64", subArchitectures: null },
      { architecture: "SCMP_ARCH_AARCH64", subArchitectures: null },
    ]);
    expect(JSON.stringify(profile)).not.toMatch(/SCMP_ACT_(LOG|TRACE|NOTIFY)/);
    for (const rule of profile.syscalls) {
      expect(["SCMP_ACT_ALLOW", "SCMP_ACT_ERRNO"]).toContain(rule.action);
    }
  });

  it("passes the shared profile validator", () => {
    expect(() => validateSeccompProfile(readProfile())).not.toThrow();
  });

  it("keeps every syscall the worker and tini need", () => {
    const allowed = allowedNames(readProfile());
    for (const name of REQUIRED_NODE_SYSCALLS) {
      expect(allowed.has(name), `missing required syscall: ${name}`).toBe(true);
    }
  });

  it("removes selected baseline syscalls and never adds a new allow", () => {
    const profile = readProfile();
    const allowed = allowedNames(profile);
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as SeccompProfile;
    const baselineAllowed = allowedNames(baseline);

    for (const name of REMOVED_SYSCALLS) {
      expect(baselineAllowed.has(name), `${name} is not in the baseline`).toBe(true);
      expect(allowed.has(name), `removed syscall still allowed: ${name}`).toBe(false);
    }
    for (const name of allowed) {
      expect(baselineAllowed.has(name), `profile added a non-baseline syscall: ${name}`).toBe(true);
    }

    expect(allowed.size).toBeLessThan(baselineAllowed.size - 200);
  });

  it("restricts socket domains and socketpair to the worker's actual use", () => {
    const socketRules = readProfile().syscalls.filter(
      (rule) => rule.action === "SCMP_ACT_ALLOW" && rule.names.length === 1 && rule.names[0] === "socket",
    );
    expect(socketRules.map((rule) => rule.args?.[0]?.value).sort((a, b) => (a ?? 0) - (b ?? 0))).toEqual([
      1, 2, 10,
    ]);
    for (const rule of socketRules) {
      expect(rule.args?.[0]).toMatchObject({ index: 0, op: "SCMP_CMP_EQ" });
    }

    const pairRule = readProfile().syscalls.find(
      (rule) => rule.action === "SCMP_ACT_ALLOW" && rule.names.includes("socketpair"),
    );
    expect(pairRule?.args?.[0]).toMatchObject({ index: 0, value: 1, op: "SCMP_CMP_EQ" });
  });

  it("forces clone3 to ENOSYS and keeps the clone namespace filter", () => {
    const profile = readProfile();
    const clone3 = profile.syscalls.find((rule) => rule.names.includes("clone3"));
    expect(clone3).toMatchObject({ action: "SCMP_ACT_ERRNO", errnoRet: 38 });

    const clone = profile.syscalls.find(
      (rule) => rule.action === "SCMP_ACT_ALLOW" && rule.names.includes("clone") && rule.args,
    );
    expect(clone?.args?.[0]).toMatchObject({
      index: 0,
      value: 2114060288,
      op: "SCMP_CMP_MASKED_EQ",
    });
    // valueTwo omitted means 0: allow clone only when no namespace flag is set.
    expect(clone?.args?.[0]?.valueTwo ?? 0).toBe(0);
    for (const flag of ["clone3", "clone"]) {
      const unconditional = profile.syscalls.some(
        (rule) => rule.action === "SCMP_ACT_ALLOW" && !rule.args && rule.names.includes(flag),
      );
      expect(unconditional, `${flag} must not be allowed unconditionally`).toBe(false);
    }
  });

  it("has no duplicate or contradictory allow rules", () => {
    const profile = readProfile();
    for (const rule of profile.syscalls) {
      expect(new Set(rule.names).size, "duplicate name inside a rule").toBe(rule.names.length);
    }
    expect(() => validateSeccompProfile(profile)).not.toThrow();
  });

  it("is up to date with the generator", () => {
    const result = spawnSync(process.execPath, [generatorPath, "--check"], {
      cwd: projectRoot,
      encoding: "utf8",
    });
    expect(result.stderr).toBe("");
    expect(result.status).toBe(0);
  });
});

describe("seccomp profile loading fails closed", () => {
  it("returns the absolute path and SHA-256 of the trusted profile", () => {
    const loaded = loadSeccompProfile(profilePath);
    expect(loaded.path).toBe(profilePath);
    expect(loaded.sha256).toMatch(/^[a-f0-9]{64}$/);
    expect(loaded.profile.defaultAction).toBe("SCMP_ACT_ERRNO");
  });

  it("rejects a missing file, invalid JSON and permissive defaults", () => {
    const dir = mkdtempSync(join(tmpdir(), "agentslab-seccomp-"));
    try {
      expect(() => loadSeccompProfile(join(dir, "missing.json"))).toThrow(NotConfiguredError);
      expect(() => loadSeccompProfile("")).toThrow(NotConfiguredError);

      const invalidJson = join(dir, "invalid.json");
      writeFileSync(invalidJson, "{ not json");
      expect(() => loadSeccompProfile(invalidJson)).toThrow(NotConfiguredError);

      const permissive = join(dir, "permissive.json");
      writeFileSync(
        permissive,
        JSON.stringify({ ...readProfile(), defaultAction: "SCMP_ACT_ALLOW" }),
      );
      expect(() => loadSeccompProfile(permissive)).toThrow(/defaultAction/);

      const logging = join(dir, "logging.json");
      writeFileSync(
        logging,
        JSON.stringify({ ...readProfile(), defaultAction: "SCMP_ACT_LOG" }),
      );
      expect(() => loadSeccompProfile(logging)).toThrow(/defaultAction/);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects duplicate and contradictory allow rules", () => {
    const duplicate = structuredClone(readProfile());
    duplicate.syscalls.push({ names: ["read"], action: "SCMP_ACT_ALLOW" });
    expect(() => validateSeccompProfile(duplicate)).toThrow(/duplicate ALLOW/);

    const contradictory = structuredClone(readProfile());
    contradictory.syscalls.push({
      names: ["read"],
      action: "SCMP_ACT_ALLOW",
      args: [{ index: 0, value: 0, op: "SCMP_CMP_EQ" }],
    });
    expect(() => validateSeccompProfile(contradictory)).toThrow(/both unconditionally and conditionally/);
  });
});
