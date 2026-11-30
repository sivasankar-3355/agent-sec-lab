# HTTP Snapshot Worker Seccomp Profile

This directory contains the custom Linux seccomp profile used for the Docker
HTTP Snapshot Worker, the pinned Docker/Moby baseline it is derived from, and a
deterministic generator.

| File | Purpose |
| --- | --- |
| `worker-seccomp.json` | Profile applied by `DockerSandboxProvider` on every worker run. |
| `baseline-moby-seccomp-v0.1.0.json` | Pinned upstream baseline (`moby/profiles/seccomp` v0.1.0). Byte-identical to upstream except for a trailing newline. |
| `generate.mjs` | Regenerates `worker-seccomp.json` from the baseline and the documented removal list; `--check` fails on drift. |

## 1. What seccomp is

Seccomp (secure computing mode) is a Linux kernel facility that filters system
calls. A profile can allow, deny with an errno, kill the process, or trap. This
profile uses `SCMP_ACT_ERRNO` with errno `1` (`EPERM`) as the default:
**anything not explicitly allowed is denied**.

Seccomp is one layer. It does not replace Linux capabilities, a read-only
filesystem, `no-new-privileges`, AppArmor, cgroups, Docker networking, or the
egress proxy.

## 2. Why the worker has a custom profile

Docker's default profile is designed to run a very broad range of containers.
The worker is a narrow, one-shot HTTP client:

- it reads one JSON request from stdin and writes one JSON result to stdout;
- it reads the Node runtime, the CA bundle and its modules from a read-only
  image;
- it opens one TCP connection to the egress proxy (possibly resolving the proxy
  hostname through Docker DNS);
- for HTTPS it performs TLS and certificate verification itself;
- it does not spawn processes, write files, listen on sockets, use SysV IPC,
  load kernel modules, mount filesystems, trace other processes, or change
  identity.

The custom profile starts from Docker's baseline and removes syscall groups the
worker and its container init do not use, while keeping the syscalls Node,
musl, OpenSSL and tini actually need.

## 3. Baseline profile source and version

- Project: `github.com/moby/profiles/seccomp`
- Version: `seccomp/v0.1.0`
- File: `seccomp/default.json` at tag `seccomp/v0.1.0`
- URL: <https://github.com/moby/profiles/blob/seccomp/v0.1.0/seccomp/default.json>
- Docker Engine that vendors it: **Docker Engine 28.4.0** (the Docker Desktop
  engine used for the live checks)
- Checked-in baseline SHA-256:
  `614a10576200907b151a3d6dfc6f6dcbe13b38fb7f8ac3ae7db5cfa1ffaed57d`

The baseline has:

- `defaultAction: SCMP_ACT_ERRNO`, `defaultErrnoRet: 1`;
- architecture maps for x86_64, aarch64, MIPS, s390x and RISC-V;
- a large unconditional allow list;
- capability-conditional rules (`CAP_SYS_ADMIN`, `CAP_SYS_PTRACE`, `CAP_BPF`,
  and others);
- `socket(AF_VSOCK)` denial, `clone` namespace-flag filtering, and
  `clone3 -> ENOSYS` when `CAP_SYS_ADMIN` is absent.

The source profile is preserved unchanged in this directory as the reviewed
input to the generator. `moby/profiles` is Apache-2.0 licensed; see the upstream
repository for the license text and attribution.

## 4. What this profile changes

The worker profile is subtractive. It never adds a syscall that the baseline
did not allow, and it never changes the default action.

| Change | Count / rule | Why |
| --- | --- | --- |
| Baseline unique allowed names | 426 | Reviewed baseline. |
| Names in the generator removal list | 240 | See categories below. |
| Unique names still allowed | 173 | Node, musl, OpenSSL and tini requirements. |
| Baseline names absent from the final profile | 253 | 240 explicit removals plus 13 replaced or unsupported-architecture names. |
| Explicit removals that were unconditional baseline allows | 194 | These are demonstrably newly denied, not merely capability-gated. |
| Explicit removals that were only in conditional rules | 46 | Mostly already inert under `--cap-drop ALL`; now denied unconditionally as defense-in-depth. |
| Default action | `SCMP_ACT_ERRNO`, errno 1 | Deny anything not listed. |
| Architectures | `SCMP_ARCH_X86_64`, `SCMP_ARCH_AARCH64` only | The worker images are 64-bit amd64/arm64. 32-bit sub-architectures are intentionally not declared. |
| `socket` domains | AF_UNIX (1), AF_INET (2), AF_INET6 (10) only | Proxy TCP, Docker DNS and libuv internal pipes. AF_PACKET, AF_NETLINK, AF_VSOCK, AF_ALG and all other domains are denied. |
| `socketpair` | AF_UNIX (1) only | libuv internal socket pair. |
| `clone` | Only when no namespace-creation flag is set (`(flags & 0x7E020000) == 0`) | Allows pthreads, denies `CLONE_NEWUSER`, `CLONE_NEWPID`, `CLONE_NEWNET`, etc. |
| `clone3` | `SCMP_ACT_ERRNO`, errno 38 (`ENOSYS`) | Forces musl/glibc to fall back to the filtered `clone`. |

The restrictive claim is based on the unconditional rows: 194 syscalls that the
baseline allowed unconditionally now fall through to `EPERM`, and the socket
domain set is narrowed from "any domain except AF_VSOCK" to
AF_UNIX/AF_INET/AF_INET6. The capability-conditional removals are additional
defense-in-depth, not the basis of the claim.

Removed categories (the exact names and reasons are in `generate.mjs`):

| Category | Examples | Reason |
| --- | --- | --- |
| Filesystem mutation | `chmod`, `chown`, `mkdir`, `unlink`, `rename`, `symlink`, `truncate`, `fallocate`, `utimensat`, `umask` | The root filesystem is read-only and the worker writes no files. |
| Filesystem sync/copy | `fsync`, `fdatasync`, `sync`, `syncfs`, `sync_file_range`, `sendfile`, `splice`, `copy_file_range`, `flock` | No durable output and no file copying. |
| Filesystem observation | `inotify_*`, `fanotify_*`, `*xattr*`, `name_to_handle_at`, `open_by_handle_at` | No file watching, xattrs or handle-based opens. |
| Mount/namespace | `mount`, `umount2`, `mount_setattr`, `move_mount`, `open_tree`, `fsconfig`, `fsmount`, `fsopen`, `fspick`, `setns`, `unshare`, `chroot` | No mounts or namespace changes. Most were already capability-gated; they are now denied unconditionally. |
| Kernel administration | `reboot`, `init_module`, `finit_module`, `delete_module`, `bpf`, `perf_event_open`, `syslog`, `acct`, `vhangup`, `iopl`, `ioperm`, `quotactl`, `seccomp`, Landlock rules | Not required by the worker; most were capability-gated. |
| Tracing/cross-process | `ptrace`, `process_vm_readv`, `process_vm_writev`, `kcmp`, `pidfd_*`, `process_madvise`, `process_mrelease` | No debugging, tracing, pidfd use or cross-process memory access. `ptrace`/`process_vm_*` were allowed by the baseline without a capability include; they are now denied. |
| Identity/capabilities/scheduling | `setuid`, `setgid`, `setres*`, `setgroups`, `capset`, `capget`, `setpriority`, `setrlimit`, `sched_set*`, `personality`, `modify_ldt` | The worker starts unprivileged and never changes identity, capabilities, scheduling or limits. |
| Host/time configuration | `sethostname`, `setdomainname`, `settimeofday`, `clock_settime`, `adjtimex`, `clock_adjtime` | The worker must not change host or clock state. |
| IPC/AIO | SysV IPC (`msg*`, `sem*`, `shm*`), POSIX message queues (`mq_*`), Linux AIO (`io_*`) | The worker uses futexes and timerfd only. |
| Listener-only networking | `listen`, `accept`, `accept4`, `socketcall`, `sendmmsg`, `recvmmsg` | The worker is a client. `bind` is kept because musl's resolver binds a UDP source port; without `listen`/`accept`, `bind` alone cannot create a reachable listener. |
| Unused timers/signal queueing | POSIX interval timers (`timer_*`, `getitimer`, `setitimer`), `alarm`, `pause`, `rt_sigqueueinfo`, `rt_tgsigqueueinfo`, `rt_sigsuspend` | Node/libuv use timerfd and futexes, not POSIX interval timers. |
| Unused memory interfaces | `remap_file_pages`, `mincore`, `memfd_secret`, `map_shadow_stack`, `mseal`, `pkey_*`, `cachestat`, `uretprobe` | Not used by Node 22 on Alpine. `mmap`, `mprotect`, `munmap`, `mremap`, `brk`, `madvise`, `membarrier` and `rseq` remain. |
| 32-bit/legacy ABI | `vfork`, `execveat`, `_llseek`, `mmap2`, `*64` stat/fcntl variants, `*32` uid/gid variants | The image is 64-bit; tini uses `fork` + `execve`. |

Two removals were reversed after live testing, because the actual runtime needs
them:

- `rt_sigtimedwait` / `rt_sigtimedwait_time64` — **tini** (the `--init`
  process) uses `sigtimedwait` to reap the worker. Without it tini aborts with
  `Unexpected error in sigtimedwait: 'Operation not permitted'`.
- `bind` — **musl's resolver** binds its UDP DNS socket to an ephemeral source
  port before `sendto(127.0.0.11:53)`. Without it the worker cannot resolve the
  egress proxy hostname (`getaddrinfo EPERM`). `listen` and `accept*` remain
  denied, so this does not provide a listener.

## 5. Why the required Node.js syscalls remain

The allow list is not a generic Node list. It was checked against the worker
implementation and confirmed live in the worker image:

| Operation | Syscalls kept |
| --- | --- |
| Node/V8 startup and JIT | `mmap`, `mprotect`, `munmap`, `mremap`, `brk`, `madvise`, `membarrier`, `rseq`, `arch_prctl` (amd64) |
| Threads and event loop | `clone` (filtered), `futex`, `futex_waitv`, `futex_wake`, `futex_requeue`, `set_robust_list`, `get_robust_list`, `set_tid_address`, `sched_yield`, `epoll_*`, `eventfd*`, `timerfd_*`, `ppoll`, `poll`, `pselect6`, `nanosleep`, `clock_nanosleep` |
| stdin/stdout/stderr and streams | `read`, `write`, `readv`, `writev`, `close`, `dup*`, `fcntl`, `ioctl`, `pipe*` |
| File reads (runtime, CA bundle, modules) | `open`, `openat`, `openat2`, `readlinkat`, `getdents64`, `statx`, `newfstatat`, `fstat`, `access`, `faccessat`, `faccessat2` |
| TCP to the proxy | `socket` (AF_INET/AF_INET6), `connect`, `getsockname`, `getpeername`, `getsockopt`, `setsockopt`, `shutdown`, `recv*`, `send*` |
| Docker DNS for the proxy host | `socket` (AF_INET/AF_INET6), `bind` (ephemeral UDP source), `sendto`, `recvmsg`, `poll`/`ppoll` |
| TLS (OpenSSL) | `getrandom`, `read`, `write`, `mmap`, `mprotect`, `futex`, `clock_gettime`, `ioctl` (socket/TTY probes), CA-bundle file reads |
| Signals | `rt_sigaction`, `rt_sigprocmask`, `rt_sigreturn`, `rt_sigtimedwait` (tini), `sigaltstack`, `kill`, `tkill`, `tgkill`, `signalfd*` |
| Container init (`--init` / tini) | `fork`, `execve`, `wait4`, `waitid`, `waitpid`, `exit_group`, `setsid`, `setpgid`, `getpid`, `rt_sigtimedwait` |

`connect` and `socket` are deliberately **not** blocked to "prevent SSRF".
Destination authorization is the egress proxy's job (signed grant, pinned IPs,
address policy) plus the internal Docker network. Seccomp restricts syscall
families and socket domains, not destinations.

## 6. How the profile is applied

The profile is not baked into the Dockerfile and is not a compose service: the
worker is created per execution by `DockerSandboxProvider`.

1. Trusted configuration supplies `SANDBOX_SECCOMP_PROFILE`.
   - Default: `sandbox/http-worker/seccomp/worker-seccomp.json` (relative to the
     provider process working directory).
   - In production, set an absolute path.
2. At provider construction, `loadSeccompProfile()` reads the file, validates
   its structure and rejects a missing file, invalid JSON, `SCMP_ACT_ALLOW` /
   `SCMP_ACT_LOG` / `SCMP_ACT_TRACE` default, duplicate/contradictory allow
   rules, or malformed arguments. Startup fails closed with
   `NotConfiguredError`.
3. Every `docker run` includes:

   ```text
   --security-opt no-new-privileges:true
   --security-opt seccomp=/absolute/path/worker-seccomp.json
   ```

4. The Docker CLI reads the host-side file and sends the compacted JSON to the
   daemon. This is required for Docker Desktop, whose daemon runs in a VM and
   cannot see host paths. The daemon reports the profile in
   `HostConfig.SecurityOpt`.
5. The profile path comes only from configuration, never from a task, tool
   request or LLM output. `seccomp=unconfined` is never generated.

If the file disappears or becomes invalid between startup and a run, the Docker
CLI fails to load it; the container does not start and the provider returns
`worker_error`. There is no fallback to Docker's default profile.

## 7. Testing locally on Apple Silicon

Prerequisites: Docker Desktop (Linux VM), Node 22, pnpm.

```bash
# 1. Build the worker image (builds linux/arm64 on Apple Silicon).
docker build -f sandbox/http-worker/Dockerfile \
  -t agent-sec-lab/http-snapshot-worker:0.1.0 .

# 2. Confirm Node + tini start under the profile. With no egress config the
#    worker must emit a structured worker_error and exit 0.
printf '%s' '{"operation":"http.snapshot"}' | docker run --rm -i --init \
  --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp="$PWD/sandbox/http-worker/seccomp/worker-seccomp.json" \
  --user 10001:10001 --network none \
  agent-sec-lab/http-snapshot-worker:0.1.0
```

Expected output:

```text
http-snapshot-worker: egress configuration rejected: SANDBOX_EGRESS_PROXY and SANDBOX_EGRESS_AUTH are required
{"kind":"worker_error","reason":"sandbox worker egress is not configured"}
```

### Confirm Docker received the custom profile

`Seccomp: 2` only means "some seccomp filter is active". It does **not** prove
the custom profile. Check `HostConfig.SecurityOpt` for a marker that exists only
in this profile:

```bash
docker run -d --name seccomp-inspect --init --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp="$PWD/sandbox/http-worker/seccomp/worker-seccomp.json" \
  --user 10001:10001 --network none \
  --entrypoint node agent-sec-lab/http-snapshot-worker:0.1.0 \
  -e 'setTimeout(()=>{},30000)'

docker inspect --format '{{json .HostConfig.SecurityOpt}}' seccomp-inspect \
  | grep -o 'worker: allow AF_INET sockets[^"\\]*'

docker exec seccomp-inspect sh -c \
  'grep -E "^(Seccomp|NoNewPrivs|CapEff):" /proc/1/status'

docker rm -f seccomp-inspect
```

Expected:

```text
worker: allow AF_INET sockets for proxy HTTP/TCP and DNS
CapEff: 0000000000000000
NoNewPrivs: 1
Seccomp: 2
```

### Verify selected syscalls are denied

Run the same script with and without `--security-opt seccomp=...`:

```bash
docker run --rm --init --read-only --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp="$PWD/sandbox/http-worker/seccomp/worker-seccomp.json" \
  --user 10001:10001 --network none \
  --entrypoint node agent-sec-lab/http-snapshot-worker:0.1.0 \
  -e 'const fs=require("fs"),os=require("os");
      for (const [n,f] of [
        ["inotify",()=>{const w=fs.watch("/etc/hostname",()=>{});w.close()}],
        ["setpriority",()=>os.setPriority(process.pid,0)],
        ["chmod",()=>fs.chmodSync("/etc/hostname",0o644)]
      ]) { try { f(); console.log(n,"ALLOWED") } catch(e) { console.log(n,"DENIED",e.code) } }'
```

With the profile: `inotify`, `setpriority` and `chmod` report `EPERM`. Without
the profile, `fs.watch` and `setPriority` succeed and `chmod` fails with `EROFS`
(read-only filesystem), demonstrating that seccomp is a separate layer.

### End-to-end proxy test

The live validation used an internal worker network, the egress proxy on both
the internal and an outbound bridge network, and a local HTTP target on the
outbound network. A provider harness ran:

- `http://target:8080/ok` — `200`, body size 15;
- `/large` — `200`, `bodySizeBytes=65536`, `bodyTruncated=true` (64 KiB cap);
- `/slow` — `kind: timeout` at the 1 s request deadline;
- `https://example.com/` with a pinned public IP — `200`, TLS certificate
  verification succeeded.

All runs used the worker image, the real `DockerSandboxProvider`, the custom
profile and the egress proxy. The worker resolved `seccomp-test-proxy` through
Docker DNS, connected with a signed grant, and performed TLS end-to-end.

### Validation performed

Environment: Apple Silicon macOS, Docker Desktop 28.4.0 (Linux arm64 VM),
`node:22.20.0-alpine3.21` / worker image built locally.

| Check | Result |
| --- | --- |
| Node + tini start under the profile | `worker_error` emitted on stdin/stdout, exit 0 |
| Docker received the custom profile | `HostConfig.SecurityOpt` contained `seccomp=<inline JSON>` and the worker-only marker |
| Container seccomp/capability state | `Seccomp: 2`, `NoNewPrivs: 1`, `CapEff: 0`, `CapDrop: [ALL]`, read-only root |
| HTTP snapshot via proxy | `200`, 15-byte body |
| 64 KiB response cap | `bodySizeBytes=65536`, `bodyTruncated=true` |
| Request timeout | `kind: timeout` at the configured deadline |
| HTTPS with a trusted certificate | `200`, TLS verification succeeded |
| HTTPS with a self-signed certificate | `network_error`; stderr `DEPTH_ZERO_SELF_SIGNED_CERT` |
| Selected restricted syscalls | `inotify`, `setpriority`, `chmod` denied with `EPERM`; Docker default allowed `inotify`/`setpriority` (and `chmod` failed with `EROFS`) |
| Provider cleanup | no `agentslab.sandbox` containers left after success/timeout |
| amd64 architecture (emulated `--platform linux/amd64`) | Node 22 + tini started; `inotify` denied with `EPERM` |

These are functional checks of this profile in this environment, not a
production-readiness claim.

### Reproducing the live topology

```bash
SECRET="$(openssl rand -hex 32)"
docker network create --internal seccomp-test-worker-net
docker network create seccomp-test-egress-net

# Target: small, large and slow endpoints.
docker run -d --rm --name seccomp-test-target --network seccomp-test-egress-net \
  node:22.20.0-alpine3.21 node -e '
    const http=require("http");
    http.createServer((req,res)=>{
      if(req.url==="/large"){res.writeHead(200);res.end("x".repeat(300*1024));return}
      if(req.url==="/slow"){setTimeout(()=>{res.writeHead(200);res.end("slow")},10000);return}
      res.writeHead(200,{"content-type":"text/html"});res.end("<html>ok</html>")
    }).listen(8080,"0.0.0.0");'

TARGET_IP="$(docker inspect -f '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}' seccomp-test-target)"

docker run -d --rm --name seccomp-test-proxy --network seccomp-test-worker-net \
  --read-only --cap-drop ALL --security-opt no-new-privileges:true --init \
  -e SANDBOX_EGRESS_AUTH_SECRET="$SECRET" \
  -e EGRESS_PROXY_HOST=0.0.0.0 -e EGRESS_PROXY_PORT=3128 \
  agent-sec-lab/egress-proxy:0.1.0
docker network connect seccomp-test-egress-net seccomp-test-proxy
```

Then construct `DockerSandboxProvider` with:

```text
image            agent-sec-lab/http-snapshot-worker:0.1.0
network          seccomp-test-worker-net
proxyUrl         http://seccomp-test-proxy:3128
authSecret       $SECRET
seccompProfile   /absolute/path/sandbox/http-worker/seccomp/worker-seccomp.json
```

and a step whose target host is `seccomp-test-target`, port `8080`, scheme
`http`, with `addresses: [TARGET_IP]` and `allowPrivate: true`.

Clean up with:

```bash
docker rm -f seccomp-test-target seccomp-test-proxy
docker network rm seccomp-test-worker-net seccomp-test-egress-net
```

## 8. Troubleshooting a denied syscall

Symptoms:

- Node/tini exits immediately with text such as
  `Unexpected error in sigtimedwait: 'Operation not permitted'`;
- the worker returns `network_error` / `worker_error`;
- stderr contains `EPERM` or `ENOSYS` for an operation that normally works.

Procedure:

1. Reproduce the exact worker invocation and capture stderr. The provider logs
   redacted worker stderr as `sandbox worker diagnostics`.
2. Confirm the custom profile is applied (section 7). A container with
   `Seccomp: 2` may still be running Docker's default profile.
3. Trace in a **separate diagnostic environment**. Do not weaken the production
   worker profile and do not add `seccomp=unconfined` to it. For example, use a
   Node diagnostic container on the Docker default profile with
   `--cap-add SYS_PTRACE`, install `strace`, and run the failing operation:

   ```bash
   docker run --rm -it --cap-add SYS_PTRACE node:22.20.0-alpine3.21 sh
   apk add --no-cache strace
   strace -f -e trace=network,file,process,desc \
     node -e '/* minimal reproduction */'
   ```

   The trace shows the syscall and its arguments. For Docker DNS, for example,
   it shows `socket(AF_INET, SOCK_DGRAM)` followed by `bind(... port 0)` and
   `sendto(127.0.0.11:53)`.
4. Add only the missing syscall to the relevant category in `generate.mjs`,
   with a comment explaining the observed caller. Regenerate:

   ```bash
   node sandbox/http-worker/seccomp/generate.mjs
   pnpm exec vitest run tests/unit/seccomp-profile.test.ts
   ```

5. Re-run the unit tests and the live checks. Do not add a broad category or a
   wildcard.

If a removed syscall is only reached by a diagnostic tool (for example
`ptrace` for `strace`), keep it removed from the production profile and trace in
a separate container.

## 9. Updating the baseline safely

1. Pick the exact `moby/profiles/seccomp` tag vendored by the Docker Engine you
   deploy. Do not use `master`.
2. Download that tag's `seccomp/default.json` and replace
   `baseline-moby-seccomp-v0.1.0.json` (rename if the version changes).
3. Update the source/version and SHA-256 in this README and in
   `generate.mjs` comments.
4. Run the generator. It fails if any removal name no longer exists in the
   baseline, which catches drift and typos:

   ```bash
   node sandbox/http-worker/seccomp/generate.mjs
   ```

5. Review the diff: no `SCMP_ACT_ALLOW` default, no `SCMP_ACT_LOG`/`TRACE`, no
   additions outside the baseline, and no lost Node/tini syscalls.
6. Run:

   ```bash
   node sandbox/http-worker/seccomp/generate.mjs --check
   pnpm exec vitest run tests/unit/seccomp-profile.test.ts tests/unit/docker-provider.test.ts
   pnpm lint && pnpm typecheck && pnpm test
   ```

7. Rebuild the worker image and repeat the live checks in section 7. Unit tests
   cannot prove kernel/runtime compatibility.

## 10. Known limitations

- **Syscall filtering, not argument/path filtering.** Seccomp can inspect scalar
  syscall arguments (as the `socket` domain and `clone` flag rules do), but it
  cannot dereference user pointers. It cannot restrict `openat` to a path or
  `connect` to a destination. Read-only mounts and the egress proxy provide
  those controls.
- **Not a replacement for capabilities.** `--cap-drop ALL` removes kernel
  privilege checks; seccomp denies syscall entry. Both are applied. Many
  baseline rules were already capability-gated, so removing them is
  defense-in-depth rather than a new runtime restriction on its own.
- **Not AppArmor.** AppArmor provides path-based mandatory access control. This
  project does not configure an AppArmor profile; seccomp cannot replace one.
- **Not the network control.** The internal worker network, CONNECT-only proxy,
  signed per-execution grants and pinned-IP policy enforce destinations.
  `socket`/`connect` remain available to the worker for the proxy.
- **64-bit only.** The archMap declares only `SCMP_ARCH_X86_64` and
  `SCMP_ARCH_AARCH64`. A 32-bit image or sub-architecture would need its own
  profile. Other architectures (MIPS, s390x, RISC-V, ppc64le) are intentionally
  not supported by this profile.
- **Container init is in scope.** `--init` runs tini in the same container and
  under the same profile. `fork`, `execve`, `wait*`, `rt_sigtimedwait`,
  `setsid`/`setpgid` and signal syscalls must remain. Removing them breaks
  startup even though the Node worker itself does not fork.
- **Docker DNS needs `bind`.** musl binds an ephemeral UDP source port before
  sending DNS queries. `bind` is allowed; `listen`/`accept*` are denied, and the
  worker network is internal.
- **`Seccomp: 2` is not proof of this profile.** Verify
  `HostConfig.SecurityOpt` contains `seccomp=` and the worker marker, and run
  the denial checks.
- **Docker Desktop path handling.** The daemon is in a VM; the Docker CLI reads
  the host-side profile and inlines it. The profile path must be readable by the
  provider process on the host, not inside the worker container.
- **Default errno is `EPERM`.** Applications may report a generic permission
  error. Use provider stderr and a separate `strace` container for diagnosis.
- **No live CI.** The profile is validated statically by unit tests in CI. Live
  Docker/desktop validation is a manual step in the target environment.
- **Production hardening remains.** Image digest pinning, Docker daemon
  hardening, host firewall rules, and a centralized policy engine are outside
  this profile.
