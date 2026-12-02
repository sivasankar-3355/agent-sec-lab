# AppArmor profile for the HTTP Snapshot Worker

This directory contains the worker-specific AppArmor profile applied to every
container started by `DockerSandboxProvider`:

```text
sandbox/http-worker/apparmor/
├── http-snapshot-worker   # profile artifact; load with apparmor_parser
└── README.md              # this file
```

The loaded profile name is `http-snapshot-worker`. Docker receives only the
name:

```text
--security-opt apparmor=http-snapshot-worker
```

Docker never reads the profile file. The file must be loaded into the host
kernel by a trusted operator before the provider starts a worker.

## 1. What AppArmor is

AppArmor is a Linux Security Module (LSM) that confines a process with a
path-based mandatory access control policy. A profile lists the files,
capabilities, network families, mount operations, signals and other kernel
objects a process may use. Anything not listed is denied by default.

AppArmor is enforced by the kernel, independently of the process's Unix uid,
mode bits and Docker arguments. A process cannot grant itself more access by
changing its uid, unless the profile explicitly allows that operation.

This profile is not a replacement for the other container controls. It
complements them:

| Control | What it enforces | What it cannot do |
| --- | --- | --- |
| **AppArmor** | Path-based file/exec/capability/network-family policy for the container process. | Does not filter IP addresses, ports or TLS content; does not replace Docker networking. |
| **Seccomp** | Syscall-number and argument filters. | Cannot inspect file paths (it sees pointers, not strings) or destination IPs. |
| **Linux capabilities** | Fine-grained kernel privilege checks (`CAP_NET_RAW`, `CAP_SYS_ADMIN`, ...). | Does not limit which files a process reads or which programs it executes. |
| **Unix permissions / uid** | Owner, group and mode-bit checks. | Root or a capability can bypass them; AppArmor still applies. |
| **Read-only root filesystem** | Prevents writes to the image filesystem regardless of path policy. | Does not stop reads, executions or network access. |
| **Docker network isolation** | Removes the external route from the worker network. | Does not stop a process from listening on or connecting within that network. |

The worker has all of these controls at once. AppArmor is the path/execution
layer; seccomp is the syscall layer; capabilities and `--read-only` are
orthogonal Docker/runtime controls; the internal Docker network and egress
proxy are the network layer.

## 2. Why the worker needs a dedicated profile

The worker is a narrow HTTP client: it reads one JSON step from stdin, loads
its compiled JavaScript, connects to one egress proxy, performs one HTTP/HTTPS
request and exits. It never writes files, starts another program or listens on
a socket.

A generic `docker-default` AppArmor profile (when AppArmor is available) still
permits broad file reads and common process operations. The dedicated profile
removes that unnecessary surface:

- the application tree is read-only and non-executable;
- the only executable files are the Node binary and Docker's `--init` helper;
- `/tmp` and `/var/tmp` are not writable;
- sensitive `/etc`, `/proc`, `/sys` and Docker/containerd paths are denied;
- all capabilities are explicitly denied;
- mount, umount, pivot_root and ptrace are denied;
- the only network families allowed are IPv4/IPv6 TCP and UDP.

## 3. Profile rules and why they exist

The profile is self-contained. It deliberately does **not** include
`<abstractions/base>`: that abstraction grants broad read access across
`/usr`, locale data and several `/proc` and `/sys` files. Every permission
below comes from a trace of the real worker image, not from a generic template.

### Profile declaration

```apparmor
profile http-snapshot-worker flags=(attach_disconnected,mediate_deleted) {
```

- `attach_disconnected`: required for containers whose mount namespace and
  root are set up before the profile is attached; it keeps path mediation
  coherent when the root is detached from the host namespace.
- `mediate_deleted`: keeps mediation effective for files that are unlinked
  while open (defense against deleted-file confusion).
- There is no `complain` flag. A profile loaded without it is in enforce mode.

### Capabilities

```apparmor
deny capability,
```

Docker also runs the worker with `--cap-drop ALL`, so the effective capability
set is already empty. The explicit deny keeps it empty even if the profile is
later combined with a broader container configuration.

### Network

```apparmor
network inet stream,
network inet dgram,
network inet6 stream,
network inet6 dgram,
```

- TCP (`stream`) is needed for the CONNECT tunnel to the egress proxy.
- UDP (`dgram`) is needed for Docker's embedded DNS resolver (127.0.0.11) when
  the worker resolves the proxy hostname. The musl resolver also binds an
  ephemeral UDP source port.
- IPv6 is included because Docker networks may be IPv6-enabled; the worker
  does not select the proxy address family itself.

AppArmor's `network` rules filter address family and socket type, **not**
destination IP address or port. The internal Docker network, the CONNECT-only
proxy, the signed per-execution grant and the pinned IP list remain the
destination controls. The profile does not change or replace the proxy.

### Application tree

```apparmor
/app/ r,
/app/** r,
deny /app/** wklx,
```

`/app` contains `package.json`, the compiled worker under
`/app/dist-worker` and the single runtime dependency `/app/node_modules/zod`.
The directory search and file reads are required. No write, lock, link or
execute permission is granted anywhere under `/app`. The explicit deny makes
that intent auditable and keeps it true if a future broad read rule is added.

### Node.js runtime and libraries

```apparmor
/usr/local/bin/node rix,
/dev/init rix,
/lib/ld-musl-*.so.1 mr,
/usr/lib/libstdc++.so.6* mr,
/usr/lib/libgcc_s.so.1* mr,
```

`ldd /usr/local/bin/node` in the actual image reports musl, `libstdc++` and
`libgcc_s`. The `*` after the library versions is required because the image
ships versioned real files behind symlinks (`libstdc++.so.6.0.33`).

`ix` means **inherit execute**: the executed program stays in the same
profile. The profile uses no `px`, `Px`, `cx`, `Cx`, `ux` or `Ux` rule, so
there is no profile transition and no unconfined escape. `/dev/init` is the
Docker `--init` helper (tini) injected by the runtime; it execs Node.

### TLS trust material

```apparmor
/etc/ssl/openssl.cnf r,
/etc/ssl/certs/** r,
/etc/ssl/cert.pem r,
```

Node/OpenSSL reads the Alpine CA bundle to verify the target certificate. No
private key, client certificate or proxy CA is present in the worker image.
The proxy performs no TLS interception; certificate verification remains
end-to-end.

### Name service and DNS

```apparmor
/etc/hosts r,
/etc/resolv.conf r,
/etc/nsswitch.conf r,
/etc/passwd r,
/etc/group r,
/etc/ld-musl-*.path r,
/etc/netsvc.conf r,
/etc/svc.conf r,
```

Docker injects `/etc/hosts`, `/etc/resolv.conf` and `/etc/hostname`. The worker
reads hosts/resolv.conf/nsswitch.conf when resolving the proxy. The
`/etc/ld-musl-*.path` and netsvc/svc files are optional musl probes; allowing
the exact paths avoids turning an `ENOENT` probe into an `EACCES` probe, which
could change resolver behavior.

`/etc/hostname` is deliberately **not** allowed. It is a readable,
non-sensitive file that the provider's enforcement probe uses to distinguish
enforce mode (EACCES) from complain mode or missing AppArmor (read succeeds).

### Process and cgroup information

```apparmor
/proc/self/auxv r,
/proc/self/cgroup r,
/proc/self/exe r,
/proc/*/auxv r,
/proc/*/cgroup r,
/proc/*/exe r,
/proc/cpuinfo r,
/proc/meminfo r,
/proc/version_signature r,
/sys/fs/cgroup/memory.max r,
/sys/fs/cgroup/memory.high r,
```

These are the exact files observed in the worker trace. Node reads
`/proc/cpuinfo`, `/proc/meminfo`, its own auxv/cgroup/exe and the cgroup memory
limits at startup. AppArmor resolves `/proc/self` to `/proc/<pid>` internally,
so both the literal `/proc/self/...` and `/proc/*/...` spellings are listed.
The wildcard is safe inside the worker's PID namespace: it can only address
itself and tini.

### Devices

```apparmor
/dev/null rw,
/dev/urandom r,
/dev/random r,
```

`/dev/null` is used as the standard-stream fallback; the random devices are
used for cryptographic randomness. No other device is allowed.

### Explicit sensitive-path denials

The profile denies `/root`, `/home`, shadow/password databases, sudoers, SSH
keys, Docker/containerd configuration and sockets, `/proc/sys`, kernel memory
interfaces and the sensitive `/sys` subtrees. These paths are already
default-denied because they have no allow rule; the explicit denials document
intent, make audit records clear and keep the deny effective if a parent rule
is broadened later.

### No shell or arbitrary program execution

```apparmor
deny /bin/** x,
deny /sbin/** x,
deny /usr/bin/** x,
deny /usr/sbin/** x,
deny /usr/local/sbin/** x,
deny /usr/local/lib/node_modules/** x,
```

The worker's logic never spawns a process. Only `/usr/local/bin/node` and
`/dev/init` have execute permission. These explicit denies cover the common
interpreter and package-manager locations. They also mean the image's `npm`
and `npx` shims cannot be executed, even if a future bug attempted it.

### Process and namespace administration

```apparmor
deny mount,
deny umount,
deny pivot_root,
deny ptrace,
```

The worker does not need any of these operations. Seccomp also removes the
relevant syscall families; AppArmor adds a path/LSM-level denial that remains
effective if a future seccomp profile accidentally permits a syscall.

## 4. Filesystem permissions

### Granted (read-only unless stated)

| Path | Permissions | Why |
| --- | --- | --- |
| `/app/`, `/app/**` | `r` | Compiled worker, `package.json`, `zod`. |
| `/usr/local/bin/node` | `rix` | Node runtime. |
| `/dev/init` | `rix` | Docker `--init` helper (tini). |
| `/lib/ld-musl-*.so.1` | `mr` | musl dynamic loader. |
| `/usr/lib/libstdc++.so.6*`, `/usr/lib/libgcc_s.so.1*` | `mr` | Node's C++/GCC runtime libraries. |
| `/etc/ssl/openssl.cnf`, `/etc/ssl/certs/**`, `/etc/ssl/cert.pem` | `r` | TLS certificate verification. |
| `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/passwd`, `/etc/group` | `r` | Name service and DNS. |
| `/etc/ld-musl-*.path`, `/etc/netsvc.conf`, `/etc/svc.conf` | `r` | Optional musl resolver probes. |
| `/proc` files listed above | `r` | Node startup metadata. |
| `/sys/fs/cgroup/memory.max`, `memory.high` | `r` | Node cgroup memory detection. |
| `/dev/null` | `rw` | Standard-stream fallback. |
| `/dev/urandom`, `/dev/random` | `r` | Cryptographic randomness. |

### Denied

- All writes under `/app` and the rest of the image (`--read-only` also
  returns `EROFS`).
- `/tmp` and `/var/tmp`. The worker needs no temporary files; the profile
  grants no write access to either. If a future worker genuinely needs a
  temporary file, add an exact path (not `/tmp/**`) and mount a `tmpfs` with
  `noexec,nosuid,nodev`.
- `/root`, `/home`, `/etc/shadow`, `/etc/gshadow`, `/etc/sudoers*`,
  `/etc/ssh/**`, `/etc/docker/**`, `/etc/containerd/**`,
  `/etc/kubernetes/**`.
- Docker/containerd sockets and state directories.
- `/proc/sys/**`, `/proc/kcore`, `/proc/kallsyms`, `/proc/*/mem` and other
  kernel inspection interfaces.
- `/sys/kernel/**`, `/sys/firmware/**`, `/sys/devices/**`, `/sys/class/**`,
  `/sys/block/**`, `/sys/bus/**`, `/sys/module/**`, `/sys/power/**`,
  `/sys/hypervisor/**`.
- All other devices.
- All executables except Node and `/dev/init`.

## 5. Executable permissions

| Executable | Mode | Why |
| --- | --- | --- |
| `/usr/local/bin/node` | `rix` | The only application runtime. |
| `/dev/init` | `rix` | Docker `--init` / tini. |
| everything else | denied | No shell, package manager or arbitrary child process. |

No rule uses `px`, `Px`, `cx`, `Cx`, `ux` or `Ux`. `ix` keeps execution inside
the same profile. There is no profile transition and no unconfined path.

## 6. Capability restrictions

The profile contains `deny capability,`, which denies every Linux capability.
Docker separately runs with `--cap-drop ALL`, so the kernel capability sets are
empty. There is no `capability` allow rule. This is intentional: the worker
does not need `CAP_NET_RAW`, `CAP_NET_BIND_SERVICE`, `CAP_DAC_OVERRIDE`,
`CAP_SYS_ADMIN` or any other capability.

## 7. Network restriction boundaries

AppArmor is used only to restrict socket families:

- IPv4/IPv6 TCP for the egress proxy;
- IPv4/IPv6 UDP for Docker's embedded DNS resolver.

It does **not** restrict destination addresses, ports or HTTP content. Those
controls remain:

1. the Docker internal worker network (`internal: true`, no external route);
2. the CONNECT-only egress proxy;
3. the HMAC-authenticated, single-use, per-execution grant;
4. the pinned IP address list and private-address policy;
5. end-to-end TLS with normal certificate verification.

The egress proxy implementation and its destination policy were not changed by
this task.

## 8. How the profile is loaded

The profile is loaded into the host kernel by a trusted operator. It is not
loaded by the worker, by an LLM/tool request or by Docker.

On the Linux Docker host:

```bash
sudo install -m 0644 \
  sandbox/http-worker/apparmor/http-snapshot-worker \
  /etc/apparmor.d/http-snapshot-worker

sudo apparmor_parser -r -W /etc/apparmor.d/http-snapshot-worker
```

`-r` replaces an existing profile, `-W` waits for the write to complete. A
profile without the `complain` flag is loaded in enforce mode. Verify:

```bash
sudo aa-status | grep http-snapshot-worker
```

The name must appear in the **profiles are in enforce mode** section, not in
the complain section.

Syntax-only validation (does not load the profile):

```bash
apparmor_parser -Q -W sandbox/http-worker/apparmor/http-snapshot-worker
```

The checked-in profile was parsed successfully with AppArmor parser 4.0.1.

## 9. How DockerSandboxProvider applies it

Trusted configuration:

| Variable | Default | Meaning |
| --- | --- | --- |
| `SANDBOX_APPARMOR_PROFILE` | `http-snapshot-worker` | Loaded profile name passed to Docker. Must be a name, never a path. |
| `SANDBOX_APPARMOR_PROFILE_FILE` | `sandbox/http-worker/apparmor/http-snapshot-worker` | Checked-in artifact read and validated at provider startup. |
| `SANDBOX_APPARMOR_REQUIRED` | `true` | Require AppArmor enforcement on every worker. |

At construction the provider:

1. validates the profile name against a strict name pattern;
2. reads and structurally validates the profile file (single enforce-mode
   declaration, correct name, container-safe flags, no blanket `file,` /
   `network,` / `capability,` rules, no `/**`, no unsafe `px`/`ux`/`cx`
   transitions, no executable `/app`, required Node/CA/network rules);
3. logs the profile path and SHA-256.

Before the first execution (and at most once per 60 seconds) the provider:

1. runs `docker info --format '{{json .SecurityOptions}}'` and requires
   `name=apparmor`;
2. starts the real worker image under the real profile with `--init`,
   `--read-only`, `--network none`, `--cap-drop ALL`, the seccomp profile and
   `--security-opt apparmor=http-snapshot-worker`;
3. runs a small Node probe that tries to read `/etc/hostname`. The probe exits
   `0` only when AppArmor denies the read with `EACCES`. A complain-mode
   profile or a host without AppArmor lets the read succeed and the probe
   exits non-zero.

Every worker container then receives:

```text
--security-opt no-new-privileges:true
--security-opt seccomp=/absolute/path/to/worker-seccomp.json
--security-opt apparmor=http-snapshot-worker
```

The profile name and file path come only from trusted configuration. They are
never derived from a step, target, tool call or LLM output. The provider never
generates `apparmor=unconfined`. It fails closed if AppArmor is required but
the host does not report it, the profile is not loaded, or the profile is in
complain mode.

`SANDBOX_APPARMOR_REQUIRED=false` is an explicit development escape hatch for
hosts without AppArmor (notably Docker Desktop on macOS). The provider logs a
warning and omits the AppArmor argument, but still applies seccomp,
no-new-privileges, `--read-only`, `--cap-drop ALL`, limits and the internal
network. Configuration validation rejects this value when
`NODE_ENV=production`.

## 10. Testing in complain mode

Complain mode logs denials without enforcing them. It is useful only while
developing a profile update; it is never the production mode.

```bash
sudo aa-complain /etc/apparmor.d/http-snapshot-worker
sudo aa-status | grep -A2 "profiles are in complain mode"
```

Run the worker normally and inspect denials:

```bash
sudo dmesg | grep -i apparmor | tail -50
# or, on systemd hosts:
sudo journalctl -k | grep -i apparmor | tail -50
```

Do **not** copy every denial into an allow rule. For each denial:

1. identify the exact path and operation from the audit record;
2. confirm the operation is required by the worker's actual code path, not by
   a diagnostic tool, shell or optional probe;
3. reproduce with a trace (`strace` in a separate diagnostic container) before
   changing the profile;
4. add the narrowest rule (exact path or minimal wildcard, minimum
   permissions);
5. rerun the positive and negative tests below.

The provider's enforcement probe deliberately fails in complain mode, so a
complain-mode host cannot serve a production worker.

## 11. Switching to enforce mode

```bash
sudo aa-enforce /etc/apparmor.d/http-snapshot-worker
# or reload from the checked-in file:
sudo apparmor_parser -r -W /etc/apparmor.d/http-snapshot-worker
sudo aa-status | grep http-snapshot-worker
```

The name must be in the enforce list. Then run the enforcement probe:

```bash
docker run --rm --init --read-only --network none --pull never \
  --log-driver none --ipc none --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp=/etc/agentslab-worker-seccomp.json \
  --security-opt apparmor=http-snapshot-worker \
  --pids-limit 32 --memory 96m --memory-swap 96m --cpus 0.1 \
  --ulimit nofile=64:64 \
  --entrypoint /usr/local/bin/node \
  agent-sec-lab/http-snapshot-worker:0.1.0 \
  -e 'const fs=require("fs");try{fs.readFileSync("/etc/hostname");process.exit(3)}catch(e){process.exit(e.code==="EACCES"?0:4)}'
```

Expected exit code: `0`. In complain mode the same probe exits `3` because the
read succeeds.

## 12. Inspecting AppArmor denials

On Ubuntu/Debian:

```bash
sudo dmesg | grep -i "apparmor=\"DENIED\""
sudo journalctl -k | grep -i "apparmor=\"DENIED\""
```

A denial record includes the profile name, operation, requested permissions,
the path and the process (`name=... pid=...`). Typical records:

```text
apparmor="DENIED" operation="open" profile="http-snapshot-worker"
  name="/etc/hostname" pid=... comm="node" requested_mask="r" denied_mask="r"
```

For a running worker, inspect Docker's view:

```bash
docker inspect --format '{{.AppArmorProfile}}' <container>
docker inspect --format '{{json .HostConfig.SecurityOpt}}' <container>
```

Expected values include `http-snapshot-worker` and
`apparmor=http-snapshot-worker`. A container that starts successfully is not
proof that the profile is enforcing; the negative probe is.

## 13. Testing on Apple Silicon Docker Desktop

**Verified result: Docker Desktop on this macOS host cannot enforce AppArmor.**
It runs containers in a LinuxKit VM whose kernel was built without AppArmor:

```text
$ docker info --format '{{json .SecurityOptions}}'
["name=seccomp,profile=builtin","name=cgroupns"]

$ docker run --rm --privileged alpine:3.21 sh -c 'cat /sys/kernel/security/lsm'
capability,bpf

$ docker run --rm --privileged alpine:3.21 sh -c \
  'cat /proc/config.gz | gunzip | grep SECURITY_APPARMOR'
# CONFIG_SECURITY_APPARMOR is not set
```

There is no `/sys/kernel/security/apparmor` directory and no `apparmor` entry
in the LSM list. Docker Desktop **silently ignores**
`--security-opt apparmor=...` when AppArmor is absent: a manual
`docker run --security-opt apparmor=http-snapshot-worker` exits successfully
without enforcing anything. This is exactly why the provider performs the
`docker info` capability check and the enforcing-probe before every execution
window; it returns `sandbox AppArmor enforcement is not available` instead of
silently running unconfined.

Do not set `SANDBOX_APPARMOR_REQUIRED=true` and claim success on Docker
Desktop. Either:

- test on a Linux host/VM with AppArmor (section 14); or
- explicitly set `SANDBOX_APPARMOR_REQUIRED=false` for local development and
  accept that AppArmor is not applied. The provider logs a warning. Production
  configuration rejects this value.

The seccomp, capability, read-only-root, limit and network-isolation controls
remain active on Docker Desktop, but they are not AppArmor.

## 14. Testing on Ubuntu / another Linux host

The live validation for this task used an Ubuntu 26.10 ARM64 Lima VM
(kernel 7.3.0, Docker 29.7.2, AppArmor enabled). The same steps apply to an
Ubuntu host or VM.

### Prepare

```bash
sudo apt-get update
sudo apt-get install -y docker.io apparmor-utils
sudo systemctl enable --now docker

# Confirm AppArmor is active in the kernel.
cat /sys/module/apparmor/parameters/enabled     # Y
cat /sys/kernel/security/lsm                    # includes apparmor
sudo aa-status
```

### Load the profile and build/load the image

```bash
sudo install -m 0644 \
  sandbox/http-worker/apparmor/http-snapshot-worker \
  /etc/apparmor.d/http-snapshot-worker
sudo apparmor_parser -r -W /etc/apparmor.d/http-snapshot-worker
sudo aa-status | grep http-snapshot-worker

docker build -f sandbox/http-worker/Dockerfile \
  -t agent-sec-lab/http-snapshot-worker:0.1.0 .
docker build -f sandbox/egress-proxy/Dockerfile \
  -t agent-sec-lab/egress-proxy:0.1.0 .
```

### Positive tests

```bash
# Node + tini start and the worker reads its application files.
printf '%s' '{"operation":"http.snapshot"}' |
docker run --rm -i --init --read-only \
  --ipc none --user 10001:10001 --cap-drop ALL \
  --security-opt no-new-privileges:true \
  --security-opt seccomp=/etc/agentslab-worker-seccomp.json \
  --security-opt apparmor=http-snapshot-worker \
  --network none \
  agent-sec-lab/http-snapshot-worker:0.1.0
# expected: {"kind":"worker_error","reason":"sandbox worker egress is not configured"} and exit 0
```

For a full HTTP/HTTPS test, start the internal worker network, the egress proxy
and a target, mint a grant with the project code, and run the worker with
`SANDBOX_EGRESS_PROXY` and `SANDBOX_EGRESS_AUTH`. The repository's
`DockerSandboxProvider` does this automatically. The live run for this task
used the actual provider through the Docker socket and observed:

- `http://aa-target:8080/` → `200`, 17-byte body;
- `https://example.com/` → `200`, 577-byte body, trusted certificate;
- self-signed HTTPS target → `network_error`,
  `DEPTH_ZERO_SELF_SIGNED_CERT`.

### Negative tests

Run a small Node script in the worker image under the profile. The repository
test used `/app/aa-negative.cjs` mounted read-only. Expected results:

| Operation | Expected |
| --- | --- |
| read `/etc/hostname` | `EACCES` |
| read `/etc/shadow` | `EACCES` |
| read `/proc/sys/kernel/hostname` | `EACCES` |
| write `/app/evil.js` | `EROFS` (read-only root) |
| write `/tmp/evil` | `EACCES` (AppArmor; tmpfs itself is writable) |
| execute `/bin/sh` | `EACCES` |
| execute `/usr/bin/env` | `EACCES` |
| read `/etc/hosts` | allowed |
| read `/etc/resolv.conf` | allowed |
| read `/etc/ssl/certs/ca-certificates.crt` | allowed |
| read `/app/package.json` | allowed |
| read `/app/node_modules/zod/package.json` | allowed |
| read `/proc/self/auxv` | allowed |
| read `/dev/urandom` | allowed |

### Prove the profile is applied

During a slow provider execution:

```bash
docker inspect --format '{{.AppArmorProfile}}' <worker>
# http-snapshot-worker
docker inspect --format '{{json .HostConfig.SecurityOpt}}' <worker>
# includes "apparmor=http-snapshot-worker" and seccomp=<inline JSON>
docker inspect --format \
  'readonly={{.HostConfig.ReadonlyRootfs}} capdrop={{.HostConfig.CapDrop}} init={{.HostConfig.Init}} user={{.Config.User}}' \
  <worker>
# readonly=true capdrop=[ALL] init=true user=10001:10001
```

## 15. Known limitations

- **No destination filtering.** AppArmor cannot restrict the IP address or
  port of a `connect()` call. The internal network, proxy, signed grant and
  pinned addresses provide that control.
- **No TLS inspection.** The worker verifies the real target certificate
  end-to-end; the proxy sees encrypted bytes. AppArmor does not change that.
- **Path-based, not data-flow-based.** A future broad read rule could expose
  files; the profile is intentionally narrow and structurally validated.
- **Profile loading is a host operation.** Docker cannot load the profile from
  the file. The operator must run `apparmor_parser` before the provider starts.
  The provider detects an unloaded profile via its probe and fails closed.
- **Docker Desktop on macOS cannot enforce AppArmor.** Its LinuxKit kernel has
  `CONFIG_SECURITY_APPARMOR` unset. Docker silently ignores the security
  option. Use a Linux VM/host for enforcement testing, or explicitly disable
  AppArmor for development.
- **Complain mode is detected, not silently accepted.** The provider's probe
  requires an `EACCES` denial; complain mode fails the probe.
- **Profile updates need evidence.** Add a rule only after a trace or audit
  record shows the worker requires it. Re-run `apparmor_parser -Q`, the unit
  tests, the positive tests and the negative tests.
- **The profile is architecture-neutral but live-tested on ARM64.** Paths cover
  both musl loaders (`ld-musl-*.so.1`); an AMD64 run should be repeated on the
  target host/VM before production rollout.
- **No Kubernetes or cloud deployment is included.** This is a Docker worker
  control.
- **Seccomp, capabilities, read-only root, limits and network isolation remain
  separate controls.** AppArmor does not replace them.

## Evidence summary

| Claim | Evidence |
| --- | --- |
| Profile created | `sandbox/http-worker/apparmor/http-snapshot-worker` |
| Profile syntax validated | `apparmor_parser -Q -W` exit 0 with AppArmor parser 4.0.1 |
| Profile loaded | Ubuntu 26.10 VM, `aa-status` lists `http-snapshot-worker` under enforce (107 enforce profiles loaded) |
| Profile applied to container | `docker inspect` showed `.AppArmorProfile=http-snapshot-worker`, `HostConfig.SecurityOpt` contained `apparmor=http-snapshot-worker` and the custom seccomp JSON; `readonly=true`, `capdrop=[ALL]`, `init=true`, `user=10001:10001` |
| Enforce behavior tested | `/etc/hostname`, `/etc/shadow`, `/proc/sys/kernel/hostname`, `/tmp` writes and `/bin/sh` execution denied; allowed reads and full HTTP/HTTPS succeeded; self-signed TLS rejected |
| Complain vs enforce distinguished | Provider probe exited `0` in enforce and `3` in complain; provider returned `sandbox AppArmor enforcement is not available` in complain |
| Docker Desktop limitation | `docker info` security options lack `name=apparmor`; privileged probe showed LSM `capability,bpf` and `# CONFIG_SECURITY_APPARMOR is not set`; provider returned `worker_error` instead of running |
