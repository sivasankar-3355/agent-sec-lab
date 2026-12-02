# Sandbox Isolation and Controlled Egress (Phase 7.4)

This document describes the Docker packaging, container isolation and network
egress design for the HTTP Snapshot Worker. It reports only controls that are
actually implemented in this repository. It does not claim production
readiness; see [Known limitations](#8-known-limitations).

## 1. Architecture and request flow

```text
recon agent (trusted app process)
  │  validated SandboxStep (host, port, pinned IPs, allowPrivate)
  ▼
Tool Broker ── authorization / target scope / output policy
  ▼
LocalToolExecutor ── re-validates the step envelope
  ▼
DockerSandboxProvider (trusted; only Docker API client)
  │  1. mints a short-lived, single-use egress grant (HMAC-SHA256)
  │  2. starts one worker container on the internal worker network
  │  3. writes the step JSON to stdin
  │  4. reads one JSON result from stdout (stderr is captured separately)
  │  5. validates the result with parseSandboxResult
  │  6. always removes the container
  ▼
worker container (non-root, read-only, no caps, no secrets, no Docker socket)
  │  CONNECT host:port + Proxy-Authorization: Bearer <grant>
  ▼
sandbox-egress-proxy (only component with an external route)
  │  verifies grant (signature, expiry, host, port, pinned IPs, single use)
  │  re-checks address policy, then connects to a pinned IP (no DNS)
  ▼
external target
```

The worker performs the TLS handshake itself. For HTTPS the proxy tunnels
encrypted bytes; it never sees HTTP methods, paths, headers or bodies.

The egress grant is created by `DockerSandboxProvider` from the already
authorized `SandboxStep`. It is never created from LLM output, task input or a
worker request body.

## 2. Docker isolation settings

| Control | Where | Purpose |
| ------- | ----- | ------- |
| Exact Node base tag | `sandbox/*/Dockerfile` | Reproducible runtime; pin `@sha256:<digest>` in production. |
| Multi-stage build | Worker/proxy Dockerfiles | Compilers and dev dependencies never reach the runtime image. |
| Non-root user | Dockerfiles (`USER 10001` / `10002`) and `--user` | No root inside the container. |
| Read-only root filesystem | Provider `--read-only`; compose `read_only: true` | The application filesystem cannot be modified at runtime. |
| No Linux capabilities | Provider `--cap-drop ALL`; compose `cap_drop: [ALL]` | Removes `NET_RAW`, `CHOWN`, etc. |
| No privilege escalation | `--security-opt no-new-privileges:true` | setuid binaries cannot elevate. |
| Worker-specific seccomp | Provider `--security-opt seccomp=<trusted path>`; profile loaded/validated at startup | Default-deny syscall filter derived from the Docker 28.4.0 Moby baseline; see [sandbox/http-worker/seccomp/README.md](../sandbox/http-worker/seccomp/README.md). |
| Worker-specific AppArmor | Provider `--security-opt apparmor=http-snapshot-worker`; profile loaded on the host and probed before execution | Path/exec/capability/network-family confinement; see [sandbox/http-worker/apparmor/README.md](../sandbox/http-worker/apparmor/README.md). |
| No TTY | Provider uses `--interactive`, never `-t` | Keeps stdout/stderr framing separate and avoids terminal injection. |
| PID limit | `--pids-limit 64` | Limits fork bombs and runaway child processes. |
| Memory limit + no swap | `--memory 128m --memory-swap 128m` | Bounds worker memory; swap is disabled. |
| CPU limit | `--cpus 0.5` | Bounds CPU consumption. |
| File descriptor limit | `--ulimit nofile=64:64` | Bounds open sockets/files. |
| Private IPC | `--ipc none` | No shared IPC namespace. |
| No volumes | Provider arguments contain no `-v`/`--mount` | No host filesystem access. |
| No Docker socket | No `-v /var/run/docker.sock` for workers | The worker cannot control Docker. |
| Image pull policy | `--pull never` | A missing image fails closed instead of pulling at execution time. |
| Network isolation attestation | Provider `docker network inspect --format '{{.Internal}}'` | Refuses to run unless Docker reports `Internal=true` for the worker network. |
| Container log driver | `--log-driver none` | Docker does not persist worker output; the provider captures stderr in memory. |
| One-shot lifecycle | No `HEALTHCHECK`; provider deadline + `docker rm -f` | A healthy worker is an exited worker. |

The worker image contains only the compiled worker, `zod` and the Node runtime.
The worker has no code path that spawns processes or a shell. The Alpine base
includes BusyBox, but the worker never invokes it; read-only root, non-root,
`--cap-drop ALL`, `no-new-privileges`, the AppArmor deny rules and the seccomp
profile constrain the image. `ENTRYPOINT` is a fixed `node` invocation.

AppArmor is applied only when the operator has loaded
`http-snapshot-worker` into the host kernel. The provider validates the
checked-in profile, requires `name=apparmor` from `docker info`, and runs a
negative probe that must receive `EACCES` on `/etc/hostname`. A host without
AppArmor, an unloaded profile, or a complain-mode profile fails closed when
`SANDBOX_APPARMOR_REQUIRED=true`. Docker Desktop on macOS cannot enforce
AppArmor; see [the AppArmor README](../sandbox/http-worker/apparmor/README.md).

## 3. Network topology

Compose defines two networks:

- `sandbox-worker-net` (`internal: true`) — no gateway, no external route.
  Only the egress proxy and short-lived worker containers are attached.
- `sandbox-egress-net` — a normal bridge with the host's outbound path. Only
  the proxy is attached.

Worker containers are created dynamically with `--network
<project>_sandbox-worker-net`. Before every execution the provider asks Docker
whether that network is `internal`; a missing or non-internal network is a
`worker_error`, so a misconfigured network name cannot silently grant direct
egress. Workers:

- cannot reach the internet directly;
- cannot reach the proxy's outbound network;
- cannot reach MongoDB, Redis, Qdrant or application services (the proxy is not
  on the application network either);
- have no published ports and no host networking.

The provider process needs Docker access. In local development it runs on the
host. If it is containerized later, only that trusted container may mount
`/var/run/docker.sock`; agents and workers must never receive it.

`HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are not used to select or authorize
the proxy. The worker reads only `SANDBOX_EGRESS_PROXY` and
`SANDBOX_EGRESS_AUTH`, which the provider injects. Network isolation is
enforced by Docker networking, not by proxy environment variables.

## 4. Egress authorization: creation and validation

The grant format is:

```text
v1.<base64url(payload)>.<base64url(HMAC-SHA256(secret, "v1." + payload))>
```

Payload (strict, no extra keys):

```json
{
  "v": 1,
  "jti": "unique grant id",
  "executionId": "provider-generated UUID",
  "iat": 1760000000,
  "exp": 1760000030,
  "host": "example.com",
  "port": 443,
  "addresses": ["93.184.216.34"],
  "allowPrivate": false,
  "scheme": "https"
}
```

Creation (trusted provider, `src/security/sandbox/docker-provider.ts`):

1. The `SandboxStep` is re-validated with the shared `sandboxStepSchema`.
2. A random execution UUID is generated; the container name is
   `agentslab-sandbox-<uuid>` (no LLM-controlled text).
3. A grant is minted for exactly `target.host`, `target.port` (or 443/80) and
   `target.addresses`, with a TTL from trusted config (default 30 s, max 60 s).
4. The grant is passed to the worker through an env file, not argv. The worker
   cannot mint a broader grant without the HMAC secret, which is never present
   in the worker container.

Validation (proxy, before any outbound connection):

1. Exact token shape and base64url encoding.
2. HMAC-SHA256 compared in constant time.
3. Strict payload shape and version.
4. `exp > now`, `iat <= now + 5 s`, `0 < exp - iat <= 60 s`.
5. Pinned addresses are valid IP literals, 1–16, unique, and contain no
   loopback/private/link-local/multicast/reserved address unless
   `allowPrivate` is true.
6. An IP-literal host must pin exactly that address.
7. The CONNECT authority host and port must equal the grant.
8. The grant id must not have been used before (single use per execution).

Failure reasons are logged internally; the proxy returns only a bare HTTP
status (`403`, `407`, `502`, `504`). The worker maps those to fixed
`SandboxResult` categories with no proxy text.

## 5. Pinned IP enforcement

The proxy never calls DNS.

- `target.addresses` comes from the application's trusted target resolver and
  is signed into the grant.
- The proxy calls `net.connect({ host: <pinned IP>, port, family })`.
- On failure it tries the next pinned address in the signed list, in order.
- The worker's CONNECT authority is only checked against the grant; it cannot
  supply an address.

This prevents DNS rebinding from changing the destination after authorization.
The earlier direct-connect worker code is replaced by this model: the worker
connects only to the proxy, and the proxy connects only to signed IPs.

## 6. Failure behavior (fail closed)

| Condition | Result |
| --------- | ------ |
| Docker CLI unavailable | `worker_error`; no local fallback |
| Worker image missing or unpullable | `worker_error` before container start (`--pull never`) |
| Worker network missing or not `internal` | `worker_error` before container start |
| Seccomp profile missing, invalid or permissive | Startup fails with `NotConfiguredError`; no container starts |
| Container creation/start failure | `worker_error` |
| Proxy unavailable | Worker returns `network_error` |
| Missing/invalid/expired/tampered grant | Proxy rejects; worker returns `policy_rejected` |
| Destination not in grant, wrong port | Proxy `403`; `policy_rejected` |
| Pinned IP mismatch/policy denial | Grant cannot be minted or is rejected |
| Worker deadline exceeded | Provider returns `timeout`; container removed |
| Caller cancellation | Container killed and removed; `CancelledError` (499) |
| Invalid worker JSON/output | `invalid_response` |
| Output over the cap, non-zero exit | `invalid_response` / `worker_error` |
| Memory/CPU/PID limit exceeded | Container exits non-zero; `worker_error` |

`SANDBOX_PROVIDER` defaults to `unavailable`. In production, if it is not set
to `docker`, recon fails closed with `sandbox_unavailable`; there is no mode
that silently executes locally instead.

## 7. Local development

Prerequisites: Node 22, pnpm, Docker with Compose.

```bash
# 1. Build the worker and proxy images.
docker build -f sandbox/http-worker/Dockerfile -t agent-sec-lab/http-snapshot-worker:0.1.0 .
docker build -f sandbox/egress-proxy/Dockerfile -t agent-sec-lab/egress-proxy:0.1.0 .

# 2. Pick a shared secret (32+ bytes) and export it to both sides.
export SANDBOX_EGRESS_AUTH_SECRET="$(openssl rand -hex 32)"

# 3. Start the internal worker network and the proxy.
docker compose -f deploy/compose.yaml up -d sandbox-egress-proxy

# 3a. On a Linux host with AppArmor, load the worker profile first.
sudo install -m 0644 \
  sandbox/http-worker/apparmor/http-snapshot-worker \
  /etc/apparmor.d/http-snapshot-worker
sudo apparmor_parser -r -W /etc/apparmor.d/http-snapshot-worker
sudo aa-status | grep http-snapshot-worker

# 4. Configure the recon worker process (on the host).
export SANDBOX_PROVIDER=docker
export SANDBOX_DOCKER_IMAGE=agent-sec-lab/http-snapshot-worker:0.1.0
export SANDBOX_DOCKER_NETWORK=agent-sec-lab-dev_sandbox-worker-net
export SANDBOX_EGRESS_PROXY_URL=http://sandbox-egress-proxy:3128
export SANDBOX_SECCOMP_PROFILE="$PWD/sandbox/http-worker/seccomp/worker-seccomp.json"
export SANDBOX_APPARMOR_PROFILE=http-snapshot-worker
export SANDBOX_APPARMOR_PROFILE_FILE="$PWD/sandbox/http-worker/apparmor/http-snapshot-worker"
export SANDBOX_APPARMOR_REQUIRED=true
# Docker Desktop on macOS: AppArmor is unavailable. For local development only,
# set SANDBOX_APPARMOR_REQUIRED=false; the provider logs a warning. Production
# rejects this value.
# SANDBOX_EGRESS_AUTH_SECRET must be the same value as step 2.

# 5. Start the recon worker in this shell (it declares the "worker" role).
pnpm exec tsx src/recon/main.ts

# The API gateway runs separately and does not need the sandbox provider:
# pnpm dev
```

The proxy is reachable from worker containers by service name on the internal
network. It publishes no host ports, so the host application cannot use it
directly (and does not need to).

To inspect a worker while it runs:

```bash
docker ps --filter label=agentslab.sandbox=true
docker inspect "$(docker ps -q --filter label=agentslab.sandbox=true | head -1)"
```

Terminated workers are removed by the provider, so `docker ps -a` will not
retain them. To observe their lifecycle after removal:

```bash
docker events --filter label=agentslab.sandbox=true
```

Use the application audit log (event `sandbox.step_failed`) and the provider's
redacted stderr log for post-mortem diagnostics. Containers left by a crashed
provider are swept at startup based on `SANDBOX_ORPHAN_MAX_AGE_MS`.

## 8. Known limitations

- **CONNECT filtering only.** The proxy enforces destination host/port/IP. It
  cannot inspect HTTPS methods, paths, headers or bodies without TLS
  interception, which is deliberately not implemented. A worker can send any
  HTTP request to an approved destination.
- **No egress content inspection.** Allowed destinations are reached over
  end-to-end TLS; the target may return malicious content. The worker still
  filters response headers and never returns the body.
- **Seccomp is one layer, not destination policy.** The worker profile denies
  unused syscall families and restricts `socket` domains, but it cannot inspect
  paths or connect addresses. `--cap-drop ALL`, the read-only root, AppArmor,
  the internal network and the signed egress proxy remain separate controls.
  See [the seccomp README](../sandbox/http-worker/seccomp/README.md) for the
  exact removals, tini/musl exceptions and limitations.
- **AppArmor is path-based, not destination- or content-aware.** It restricts
  files, executables, capabilities and socket families, but not IP addresses,
  ports or TLS payloads. It also requires the profile to be loaded on the host
  kernel by an operator. Docker Desktop on macOS cannot enforce it
  (`CONFIG_SECURITY_APPARMOR` is unset) and Docker silently ignores the option;
  the provider's `docker info` check and negative probe fail closed instead.
  See [the AppArmor README](../sandbox/http-worker/apparmor/README.md).
- **The worker profile is 64-bit amd64/arm64 only.** Other architectures need
  their own reviewed profile and baseline. The AppArmor profile is
  architecture-neutral in its paths but was live-tested on ARM64.
- **Application-level pinning, not firewall-level.** The proxy connects only to
  signed IPs, but host firewall rules and Docker daemon hardening remain part of
  the deployment. A compromised Docker daemon or host defeats these controls.
- **The provider is trusted and powerful.** It can access the Docker daemon.
  Protect the provider process and the Docker socket; do not expose them to
  agents.
- **Compose is local-development configuration.** `internal: true` is enforced
  by Docker's iptables rules on the host. Production orchestration should
  reproduce the same two-network topology and verify it independently.
- **Single-use grants are tracked in memory.** One grant authorizes one
  CONNECT, matching one `http.snapshot` execution. A proxy restart inside the
  grant's short TTL drops the replay cache; expiry remains the hard bound.
  Supporting multiple requests per execution would require a new grant or a
  revised replay policy.
- **Secret rotation.** `SANDBOX_EGRESS_AUTH_SECRET` must be identical in the
  provider and the proxy. Rotating it requires restarting both; grants minted
  with the old key are rejected.
- **Image pinning.** The Dockerfiles pin an exact Node tag but not a digest by
  default. `--pull never` prevents surprise pulls, but reproducibility requires
  pinning `image@sha256:<digest>` in `SANDBOX_DOCKER_IMAGE`.
- **No Kubernetes/AWS deployment.** Out of scope for this phase.
- **No live Docker integration test in CI.** Provider lifecycle is tested with
  an injected command runner; Docker daemon behavior must be validated in the
  target environment.

## 9. Inspecting workers

```bash
# Running workers (normally short-lived)
docker ps --filter label=agentslab.sandbox=true

# Full configuration of one worker
docker inspect <container>

# Verify isolation settings
docker inspect <container> \
  --format '{{.HostConfig.Privileged}} {{.HostConfig.ReadonlyRootfs}} {{.HostConfig.CapDrop}} {{.HostConfig.NetworkMode}} {{.HostConfig.SecurityOpt}}'
```

Expected: `false true [ALL] <project>_sandbox-worker-net [no-new-privileges:true seccomp=<inline JSON> apparmor=http-snapshot-worker]`
when AppArmor is required. `.AppArmorProfile` should also be
`http-snapshot-worker`. `Seccomp: 2` in `/proc/1/status` only proves a filter is
active; check `HostConfig.SecurityOpt` for the worker-specific seccomp marker
and the AppArmor profile name.

## 10. Troubleshooting

| Symptom | Likely cause | Check |
| ------- | ------------ | ----- |
| `sandbox worker image is not available` | Image not built locally or wrong tag | `docker image inspect <image>` |
| `sandbox container could not be started` | Docker daemon/permissions/network missing | `docker info`, `docker network ls` |
| `sandbox egress request was denied by policy` | Grant expired/used, host/port mismatch, private IP | Proxy stderr logs (`egress.reject`) and provider audit |
| `sandbox could not complete the request` | Proxy unreachable or target connection failed | Proxy logs, `docker network inspect ...sandbox-worker-net` |
| Timeout | Worker/proxy deadline or target stall | Provider log `sandbox worker timed out` |
| Orphaned containers | Provider crash | `docker ps --filter label=agentslab.sandbox=true`; restart provider to sweep |
| Worker cannot resolve the proxy | Network attachment wrong | `docker inspect` worker `NetworkSettings.Networks` |
| `EPERM`/`ENOSYS` in worker stderr | A syscall was denied by the worker profile or tini/libc needs one that was removed | Reproduce under `strace` in a separate diagnostic container; see the seccomp README troubleshooting section |
| Provider startup fails with `sandbox seccomp profile invalid` | `SANDBOX_SECCOMP_PROFILE` missing/invalid/permissive | Run `node sandbox/http-worker/seccomp/generate.mjs --check`; fix the path/profile |
| `sandbox AppArmor enforcement is not available` | Host lacks AppArmor (`docker info` has no `name=apparmor`), profile not loaded, or profile in complain mode | `docker info --format '{{json .SecurityOptions}}'`; `sudo aa-status \| grep http-snapshot-worker`; run the README probe; reload with `apparmor_parser -r -W` |
| Provider startup fails with `sandbox AppArmor profile invalid` | `SANDBOX_APPARMOR_PROFILE_FILE` missing/invalid, name mismatch, complain flag, blanket rule | `make sandbox-apparmor-check`; compare with `sandbox/http-worker/apparmor/http-snapshot-worker`; load with `apparmor_parser -Q` |
