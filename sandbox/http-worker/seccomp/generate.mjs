#!/usr/bin/env node
/* global console, process */
/**
 * Generate the HTTP Snapshot Worker seccomp profile from a pinned Docker/Moby
 * default profile.
 *
 * The baseline is `github.com/moby/profiles/seccomp` v0.1.0, the version
 * vendored by Docker Engine 28.4.0:
 *
 *   https://github.com/moby/profiles/blob/seccomp/v0.1.0/seccomp/default.json
 *
 * The worker profile is subtractive: it starts from the baseline, removes only
 * named syscall groups that the worker (and its container init process) do not
 * need, and adds narrower rules for socket domains, socketpair, clone3 and
 * clone. It never adds a syscall that the baseline did not allow and it never
 * changes `defaultAction` away from `SCMP_ACT_ERRNO`.
 *
 * Run from anywhere:
 *
 *   node sandbox/http-worker/seccomp/generate.mjs
 *
 * The generated file is checked in; tests compare it with this generator's
 * output so drift is caught.
 */

import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const here = dirname(fileURLToPath(import.meta.url));
const baselinePath = join(here, "baseline-moby-seccomp-v0.1.0.json");
const outputPath = join(here, "worker-seccomp.json");

/**
 * Syscalls removed from the baseline allow list.
 *
 * Every entry must exist in the baseline profile; the generator fails if a
 * name is misspelled or disappears when the baseline is updated. Categories
 * are documentation only: the runtime effect is the same (the syscall falls
 * through to SCMP_ACT_ERRNO / EPERM).
 */
const REMOVALS = {
  // The worker only reads files. The root filesystem is read-only, so these
  // mutations would already fail; denying them removes the syscall surface.
  filesystemMutation: [
    "chmod",
    "fchmod",
    "fchmodat",
    "fchmodat2",
    "chown",
    "fchown",
    "fchown32",
    "fchownat",
    "lchown",
    "lchown32",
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
    "utimensat_time64",
    "futimesat",
    "umask",
  ],
  // No durable writes, no page-cache flushing, no bulk file copies.
  filesystemSyncAndCopy: [
    "sync",
    "syncfs",
    "sync_file_range",
    "sync_file_range2",
    "fsync",
    "fdatasync",
    "msync",
    "readahead",
    "fadvise64",
    "fadvise64_64",
    "arm_fadvise64_64",
    "arm_sync_file_range",
    "copy_file_range",
    "sendfile",
    "sendfile64",
    "splice",
    "tee",
    "vmsplice",
    "flock",
  ],
  // The worker does not watch files, does not use extended attributes and does
  // not open files by handle.
  filesystemObservation: [
    "inotify_add_watch",
    "inotify_init",
    "inotify_init1",
    "inotify_rm_watch",
    "fanotify_init",
    "fanotify_mark",
    "open_by_handle_at",
    "name_to_handle_at",
    "lookup_dcookie",
    "getxattr",
    "lgetxattr",
    "fgetxattr",
    "listxattr",
    "llistxattr",
    "flistxattr",
    "setxattr",
    "lsetxattr",
    "fsetxattr",
    "removexattr",
    "lremovexattr",
    "fremovexattr",
    "getxattrat",
    "listxattrat",
    "setxattrat",
    "removexattrat",
  ],
  // Privileged kernel interfaces. Most are already gated by capabilities in
  // the baseline; dropping the capability-gated rules makes them denied
  // unconditionally instead of relying on --cap-drop ALL.
  mountAndNamespace: [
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
    "listmount",
    "statmount",
    "setns",
    "unshare",
    "chroot",
  ],
  kernelAdministration: [
    "reboot",
    "init_module",
    "finit_module",
    "delete_module",
    "acct",
    "syslog",
    "vhangup",
    "iopl",
    "ioperm",
    "quotactl",
    "quotactl_fd",
    "bpf",
    "perf_event_open",
    "seccomp",
    "landlock_add_rule",
    "landlock_create_ruleset",
    "landlock_restrict_self",
  ],
  // No process tracing, debugging, cross-process memory access or pidfd use.
  tracingAndCrossProcess: [
    "ptrace",
    "process_vm_readv",
    "process_vm_writev",
    "kcmp",
    "process_madvise",
    "process_mrelease",
    "pidfd_open",
    "pidfd_send_signal",
    "pidfd_getfd",
  ],
  // The worker starts as the unprivileged sandbox user and never changes
  // identity, capabilities, scheduling or resource limits. Tini (PID 1) does
  // not need these either. fork/wait/execve are deliberately kept for tini.
  identityAndScheduling: [
    "setuid",
    "setuid32",
    "setgid",
    "setgid32",
    "setreuid",
    "setreuid32",
    "setregid",
    "setregid32",
    "setresuid",
    "setresuid32",
    "setresgid",
    "setresgid32",
    "setfsuid",
    "setfsuid32",
    "setfsgid",
    "setfsgid32",
    "setgroups",
    "setgroups32",
    "capset",
    "capget",
    "setpriority",
    "setrlimit",
    "ioprio_set",
    "sched_setaffinity",
    "sched_setattr",
    "sched_setparam",
    "sched_setscheduler",
    "personality",
    "modify_ldt",
    "sethostname",
    "setdomainname",
    "settimeofday",
    "stime",
    "clock_settime",
    "clock_settime64",
    "adjtimex",
    "clock_adjtime",
    "clock_adjtime64",
  ],
  // The worker uses futexes and timerfd, not SysV IPC, POSIX message queues or
  // Linux AIO. It never creates a listener: it is an HTTP client.
  ipcAndAio: [
    "ipc",
    "msgctl",
    "msgget",
    "msgrcv",
    "msgsnd",
    "semctl",
    "semget",
    "semop",
    "semtimedop",
    "semtimedop_time64",
    "shmat",
    "shmctl",
    "shmdt",
    "shmget",
    "mq_getsetattr",
    "mq_notify",
    "mq_open",
    "mq_timedreceive",
    "mq_timedreceive_time64",
    "mq_timedsend",
    "mq_timedsend_time64",
    "mq_unlink",
    "io_cancel",
    "io_destroy",
    "io_getevents",
    "io_pgetevents",
    "io_pgetevents_time64",
    "io_setup",
    "io_submit",
  ],
  // No listening sockets, no multicast/batch send helpers and no 32-bit
  // socketcall multiplexer that could bypass the socket domain filter.
  networkingExtras: [
    "listen",
    "accept",
    "accept4",
    "socketcall",
    "sendmmsg",
    "recvmmsg",
    "recvmmsg_time64",
  ],
  // POSIX interval timers and signal-queueing calls are unused. Core signal
  // handling (rt_sigaction, rt_sigprocmask, rt_sigreturn, sigaltstack, tgkill)
  // and timerfd remain available.
  timersAndSignalQueueing: [
    "alarm",
    "pause",
    "getitimer",
    "setitimer",
    "timer_create",
    "timer_delete",
    "timer_getoverrun",
    "timer_gettime",
    "timer_gettime64",
    "timer_settime",
    "timer_settime64",
    "rt_sigqueueinfo",
    "rt_tgsigqueueinfo",
    "rt_sigsuspend",
  ],
  // Unused memory-management and kernel-hardening interfaces. mmap, mprotect,
  // munmap, mremap, brk, madvise, futex, membarrier and rseq are kept.
  unusedMemoryInterfaces: [
    "cachestat",
    "uretprobe",
    "remap_file_pages",
    "mincore",
    "memfd_secret",
    "map_shadow_stack",
    "mseal",
    "pkey_alloc",
    "pkey_free",
    "pkey_mprotect",
  ],
  // 32-bit process creation; the worker images are 64-bit (amd64/arm64) and
  // tini uses fork(). execve is kept; execveat is not used.
  processCreationExtras: ["vfork", "execveat"],
  // Legacy 32-bit ABI variants. The archMap deliberately supports only 64-bit
  // amd64 and arm64, so these names cannot be reached by the worker.
  legacy32Bit: [
    "_llseek",
    "_newselect",
    "mmap2",
    "stat64",
    "lstat64",
    "fstat64",
    "fstatat64",
    "fcntl64",
    "chown32",
    "getuid32",
    "getgid32",
    "geteuid32",
    "getegid32",
    "getgroups32",
    "getresuid32",
    "getresgid32",
    "get_thread_area",
    "set_thread_area",
    "ugetrlimit",
  ],
};

const UNSUPPORTED_ARCH_RULES = new Set(["ppc64le", "s390", "s390x", "riscv64"]);

function fail(message) {
  throw new Error(`worker-seccomp generator: ${message}`);
}

function assertObject(value, label) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    fail(`${label} must be an object`);
  }
}

const baseline = JSON.parse(readFileSync(baselinePath, "utf8"));
assertObject(baseline, "baseline");
if (baseline.defaultAction !== "SCMP_ACT_ERRNO" || baseline.defaultErrnoRet !== 1) {
  fail("baseline default action is not SCMP_ACT_ERRNO/1");
}

const removalSet = new Set();
for (const [category, names] of Object.entries(REMOVALS)) {
  for (const name of names) {
    if (removalSet.has(name)) fail(`duplicate removal '${name}'`);
    removalSet.add(name);
  }
  if (names.length === 0) fail(`empty removal category '${category}'`);
}

const baselineAllowed = new Set();
for (const rule of baseline.syscalls) {
  if (rule.action === "SCMP_ACT_ALLOW") {
    for (const name of rule.names) baselineAllowed.add(name);
  }
}
for (const name of removalSet) {
  if (!baselineAllowed.has(name)) {
    fail(`'${name}' is not allowed by the baseline; update the removal list`);
  }
}

// Keep only the architectures used by the worker image. Docker tags its
// architecture map with SCMP_ARCH_AARCH64 for Linux arm64.
const archMap = baseline.archMap
  .filter((entry) => entry.architecture === "SCMP_ARCH_X86_64" || entry.architecture === "SCMP_ARCH_AARCH64")
  .map((entry) => ({ architecture: entry.architecture, subArchitectures: null }));
if (archMap.length !== 2) fail("baseline is missing amd64 or arm64");

// Rules that are replaced wholesale by the worker-specific rules below.
const REPLACED_NAMES = new Set(["socket", "socketpair", "clone3", "personality"]);

function keepRule(rule) {
  if (rule.includes?.caps !== undefined) return false; // capability-gated: drop
  if (rule.includes?.arches?.some((arch) => UNSUPPORTED_ARCH_RULES.has(arch))) return false;
  // Drop a rule only when every one of its names is replaced. Multi-name
  // baseline rules (for example the main allow list, which also contains
  // socketpair) keep their remaining names.
  if (rule.names.every((name) => REPLACED_NAMES.has(name))) return false;
  return true;
}

const syscalls = [];
for (const rule of baseline.syscalls) {
  if (!keepRule(rule)) continue;
  const names = rule.names.filter(
    (name) => !removalSet.has(name) && !REPLACED_NAMES.has(name),
  );
  if (names.length === 0) continue;
  syscalls.push({ ...rule, names });
}

// The worker is an HTTP client: it needs AF_UNIX (libuv internal pipes),
// AF_INET and AF_INET6 (the egress proxy). AF_PACKET, AF_NETLINK, AF_VSOCK,
// AF_ALG and every other domain are denied by the default action.
syscalls.push(
  {
    names: ["socket"],
    action: "SCMP_ACT_ALLOW",
    comment: "worker: allow AF_UNIX sockets only for socketpair",
    args: [{ index: 0, value: 1, op: "SCMP_CMP_EQ" }],
  },
  {
    names: ["socket"],
    action: "SCMP_ACT_ALLOW",
    comment: "worker: allow AF_INET sockets for proxy HTTP/TCP and DNS",
    args: [{ index: 0, value: 2, op: "SCMP_CMP_EQ" }],
  },
  {
    names: ["socket"],
    action: "SCMP_ACT_ALLOW",
    comment: "worker: allow AF_INET6 sockets for proxy HTTP/TCP and DNS",
    args: [{ index: 0, value: 10, op: "SCMP_CMP_EQ" }],
  },
  {
    names: ["socketpair"],
    action: "SCMP_ACT_ALLOW",
    comment: "worker: libuv internal socketpair is AF_UNIX only",
    args: [{ index: 0, value: 1, op: "SCMP_CMP_EQ" }],
  },
  {
    names: ["clone3"],
    action: "SCMP_ACT_ERRNO",
    errnoRet: 38,
    comment: "worker: force musl/glibc to fall back to clone (ENOSYS)",
  },
);

// The baseline clone rule is preserved: it allows clone only when none of the
// namespace-creation flags are set (SCMP_CMP_MASKED_EQ with valueTwo = 0).
// That covers pthread_create but denies CLONE_NEWUSER/NEWPID/NEWNET/... .
const cloneRule = syscalls.find((rule) => rule.names.includes("clone") && rule.args !== undefined);
if (cloneRule === undefined) fail("baseline clone filter rule is missing");

const profile = {
  defaultAction: "SCMP_ACT_ERRNO",
  defaultErrnoRet: 1,
  archMap,
  syscalls,
};

const rendered = `${JSON.stringify(profile, null, 2)}\n`;
const allowedNames = new Set();
for (const rule of syscalls) {
  if (rule.action === "SCMP_ACT_ALLOW") for (const name of rule.names) allowedNames.add(name);
}

if (process.argv.includes("--check")) {
  const existing = readFileSync(outputPath, "utf8");
  if (existing !== rendered) {
    console.error(
      `worker-seccomp: ${outputPath} is stale; run node sandbox/http-worker/seccomp/generate.mjs`,
    );
    process.exit(1);
  }
  console.log("worker-seccomp: profile matches the generator (up to date)");
} else {
  writeFileSync(outputPath, rendered);
  console.log(
    `worker-seccomp: wrote ${outputPath}\n` +
      `  baseline syscalls: ${baselineAllowed.size}\n` +
      `  removed: ${removalSet.size}\n` +
      `  allowed now: ${allowedNames.size}\n` +
      `  rules: ${syscalls.length}`,
  );
}
