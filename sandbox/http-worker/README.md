# HTTP Snapshot Worker

Standalone worker for the single sandbox operation `http.snapshot`. It runs in
a short-lived Docker container created by `DockerSandboxProvider`; it is never
wired into the application process.

The worker is deliberately small: it reads one JSON request from stdin, asks the
sandbox egress proxy for a single CONNECT tunnel, performs one HTTP/HTTPS
snapshot, and writes one JSON result to stdout.

```text
sandbox/http-worker/
├── Dockerfile
├── README.md
├── apparmor/
│   ├── http-snapshot-worker   # enforce-mode profile
│   └── README.md
├── seccomp/
│   ├── worker-seccomp.json
│   └── README.md
├── tsconfig.json
├── tsconfig.build.json
└── src/
    ├── index.ts       process protocol: stdin -> handler -> stdout
    ├── handler.ts     validation, orchestration, safe result mapping
    └── http-client.ts egress-proxy CONNECT tunnel, TLS, limits
```

See `docs/sandbox-isolation.md` for the full architecture and security model.

## Run

In production the provider starts the container with:

- `SANDBOX_EGRESS_PROXY=http://sandbox-egress-proxy:3128`
- `SANDBOX_EGRESS_AUTH=<signed per-execution grant>`
- `--network <internal worker network>`

```bash
docker build -f sandbox/http-worker/Dockerfile -t agent-sec-lab/http-snapshot-worker:0.1.0 .
pnpm worker:http-snapshot < step.json   # local only; requires the same env vars
```

`HTTP_PROXY`, `HTTPS_PROXY` and `NO_PROXY` are ignored. Missing or malformed
`SANDBOX_EGRESS_*` configuration fails closed with a `worker_error` result.

Typecheck: `pnpm typecheck` (includes this worker) or
`tsc -p sandbox/http-worker/tsconfig.json`.

Tests: `pnpm exec vitest run tests/unit/http-worker.test.ts`.

AppArmor profile tests: `make sandbox-apparmor-check`.

## Process protocol

The worker reads **exactly one JSON document from stdin** (maximum 64 KiB) and
writes **exactly one JSON result to stdout**, followed by a newline. Diagnostics
go to stderr. Nothing else is printed to stdout.

Exit codes: `0` when a structured `SandboxResult` was produced (including
failure results), `1` when no result could be written.

### Input

```json
{
  "operation": "http.snapshot",
  "request": { "method": "GET", "timeoutMs": 10000, "maxResponseBytes": 262144 },
  "target": {
    "input": "https://example.com",
    "canonical": "https://example.com/",
    "host": "example.com",
    "scheme": "https",
    "port": 443,
    "addresses": ["93.184.216.34"],
    "allowPrivate": false
  },
  "constraints": { "maxRedirects": 0, "allowPrivate": false, "pinAddresses": true }
}
```

Validated with the shared `sandboxStepSchema`:

- Only `http.snapshot`; unknown operations and extra properties are rejected.
- `GET` only, no request body.
- `timeoutMs` is an integer in `1..10000`; `maxResponseBytes` in `1..262144`.
- `maxRedirects` must be `0`; `pinAddresses` must be `true`.
- Pinned addresses must be IP literals. Private/loopback/link-local/reserved
  addresses are rejected unless `allowPrivate` is true for the target and
  constraints.
- A host-only target without `scheme` defaults to HTTPS.
- The canonical URL host/scheme/port must agree with `target`. An IP-literal
  target must pin exactly that address.

### Output

```json
{
  "kind": "http_snapshot",
  "response": {
    "target": "https://example.com/",
    "statusCode": 200,
    "headers": { "content-type": "text/html", "server": "nginx" },
    "bodySizeBytes": 1250,
    "bodyTruncated": false,
    "durationMs": 240
  }
}
```

- `target` echoes the exact authorized `target.canonical`.
- `404` and `500` are successful snapshots; status is data.
- Only `cache-control`, `content-length`, `content-type`, `location` and
  `server` are returned, lowercase, first value, at most 1024 chars.
- The body is never retained or returned.
- `bodyTruncated` is `true` when the body continued past
  `request.maxResponseBytes`; `bodySizeBytes` is then exactly the limit.
- The result is validated with `sandboxResultSchema` before serialization.

Failure results use fixed, code-owned reasons:

| Worker outcome | `SandboxResult` | Reason |
| -------------- | --------------- | ------ |
| invalid JSON / step | `policy_rejected` | contract mismatch or invalid JSON |
| target inconsistency | `policy_rejected` | target policy violation |
| proxy 403/407 | `policy_rejected` | sandbox egress denied by policy |
| proxy 502/504 | `network_error` | sandbox could not complete the request |
| deadline | `timeout` | sandbox request timed out |
| bad upstream response | `invalid_response` | invalid HTTP response |
| internal failure | `worker_error` | sandbox worker failed |

Proxy and transport error text is written to stderr after redaction and
truncation. It is never copied into the structured result.

## Egress: proxy only

The worker does not connect to the target. It opens a TCP connection to the
configured proxy and sends:

```http
CONNECT example.com:443 HTTP/1.1
Host: example.com:443
Proxy-Authorization: Bearer v1.<payload>.<hmac>
Proxy-Connection: Keep-Alive
```

One CONNECT per execution. The proxy:

- verifies the HMAC, expiry, execution binding, host, port and single use;
- connects only to the signed pinned IP addresses (never DNS);
- rejects loopback, private, link-local, metadata, multicast and reserved
  addresses unless the grant explicitly allows private destinations;
- returns `200 Connection Established`, after which bytes flow end to end.

The worker does not use `HTTP_PROXY`/`HTTPS_PROXY`; only
`SANDBOX_EGRESS_PROXY` and `SANDBOX_EGRESS_AUTH` are accepted.

## TLS

After CONNECT, for HTTPS targets the worker wraps the tunnel in
`tls.connect` with:

- `host` = the original target hostname;
- `servername` = the original hostname (SNI);
- no `rejectUnauthorized` override (Node default `true`);
- no `checkServerIdentity` override.

Certificate and hostname verification therefore run against the real target
hostname, not the pinned IP. The proxy only sees encrypted bytes. There is no
TLS interception.

## Requests and redirects

- `GET` only, no body, no caller-supplied headers.
- Fixed worker headers: sandbox user agent, HTML-oriented `Accept`,
  `accept-encoding: identity`, `connection: close`.
- Redirects are never followed; `3xx` is returned as a snapshot.
- `Host` is derived from the trusted target host/port.

## Limits

| Limit | Value |
| ----- | ----- |
| stdin document | 64 KiB |
| request timeout | 10 s |
| response body | 256 KiB |
| reported duration | 15 s |
| pinned addresses | 16 |
| header value | 1024 chars |

The timeout is a wall-clock deadline covering proxy CONNECT, TLS and body. The
body is streamed and counted, never buffered; reading stops when the limit is
exceeded.

## Docker image

- Exact Node 22 base tag (pin `@sha256:<digest>` for production).
- Multi-stage build; runtime includes only compiled output, `zod` and Node.
- Runs as uid/gid `10001`, no shell-based entrypoint.
- The provider adds `--read-only`, `--cap-drop ALL`,
  `--security-opt no-new-privileges:true`,
  `--security-opt seccomp=<trusted worker profile>`,
  `--security-opt apparmor=http-snapshot-worker`, memory/CPU/PID limits,
  `--ipc none`, no volumes, no Docker socket and `--pull never`.
- One-shot: no `HEALTHCHECK`; the provider enforces the deadline and removes
  the container.

## Seccomp

The worker runs under a custom, default-deny seccomp profile:
`sandbox/http-worker/seccomp/worker-seccomp.json`. It is derived from the
Docker 28.4.0 Moby baseline, removes unused syscall families, and restricts
`socket` domains to AF_UNIX/AF_INET/AF_INET6. `socket` and `connect` remain
available because destination policy is enforced by the egress proxy, not
seccomp.

The profile is loaded and validated at provider startup (fail closed) and is
passed to Docker as `--security-opt seccomp=<absolute path>`. It is not baked
into this image. See
[seccomp/README.md](seccomp/README.md) for the baseline, removals, tini/musl
exceptions, live test procedure and limitations.

## AppArmor

When the host kernel supports AppArmor, the provider also applies the
worker-specific profile `http-snapshot-worker`:

```text
--security-opt apparmor=http-snapshot-worker
```

The profile is loaded into the host kernel by the operator with
`apparmor_parser`; the provider validates the checked-in artifact, checks that
Docker reports `name=apparmor`, and starts a probe that must receive `EACCES`
when reading `/etc/hostname`. This distinguishes enforce mode from complain
mode and from a host without AppArmor. The profile grants read-only access to
`/app`, Node and its libraries, the CA bundle, DNS files and the exact `/proc`
and cgroup files Node reads; it denies writes, `/tmp`, shells, other
executables, capabilities, mount/ptrace and sensitive host paths.

Docker Desktop on macOS cannot enforce AppArmor (its LinuxKit kernel has
`CONFIG_SECURITY_APPARMOR` unset and Docker silently ignores the option), so the
provider fails closed there when `SANDBOX_APPARMOR_REQUIRED=true`. See
[apparmor/README.md](apparmor/README.md) for loading, enforcement, Ubuntu
testing, Docker Desktop evidence and limitations.

## Security limitations

- **The proxy filters destinations, not HTTPS content.** Without TLS
  interception it cannot inspect methods, paths, headers or bodies. A worker
  can send any HTTP request to an approved destination.
- **Pinning is application-level.** Docker networking is the real isolation
  boundary. Host firewall and Docker daemon hardening remain deployment
  responsibilities.
- **The grant is a bearer capability.** A compromised worker can use its own
  grant for its approved destination until it expires or is consumed, but
  cannot broaden it or forge another.
- **The proxy is in the trust boundary.** A compromised proxy could ignore
  grants. Protect its container and secret.
- **No body analysis.** The worker returns header metadata and size only.
- **Single use.** One grant = one CONNECT = one snapshot. Retries require a
  new execution.
