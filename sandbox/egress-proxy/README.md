# Sandbox Egress Proxy

CONNECT-only proxy for sandboxed HTTP Snapshot Workers. It is the only
component with an external network path; the worker network is internal and the
worker containers never join the proxy's egress network.

See `docs/sandbox-isolation.md` for the full architecture.

## What it accepts

- `CONNECT host:port` with `Proxy-Authorization: Bearer <egress-grant>`.
- `GET /healthz` (unauthenticated, returns `ok`; no administration data).

Everything else is rejected with `405`. It is not an HTTP forward proxy and has
no administration/control endpoint.

The grant is minted by `DockerSandboxProvider`
(`src/security/sandbox/egress-auth.ts`) and is:

- HMAC-SHA256 authenticated;
- bound to one execution, host, port and pinned IP list;
- valid for at most 60 seconds (default 30);
- single-use within a proxy process lifetime.

The proxy never resolves a hostname. It connects only to the signed pinned IPs
in order, and rejects loopback, private, link-local, metadata, multicast,
reserved and IPv4-mapped IPv6 destinations unless the grant sets
`allowPrivate: true`.

For HTTPS, the tunnel is end-to-end: the worker performs TLS and certificate
verification. The proxy sees encrypted bytes and cannot inspect methods, paths,
headers or bodies.

## Configuration

| Variable | Default | Meaning |
| -------- | ------- | ------- |
| `SANDBOX_EGRESS_AUTH_SECRET` | required | Shared HMAC secret, minimum 32 bytes. Must match the provider. |
| `EGRESS_PROXY_HOST` | `0.0.0.0` | Listen address inside the container. |
| `EGRESS_PROXY_PORT` | `3128` | Listen port. Never publish it to the host. |
| `EGRESS_PROXY_CONNECT_TIMEOUT_MS` | `10000` | CONNECT + address failover budget. |
| `EGRESS_PROXY_MAX_TUNNEL_MS` | `20000` | Hard tunnel lifetime. |
| `EGRESS_PROXY_MAX_CONNECTIONS` | `128` | Concurrent socket cap. |
| `EGRESS_PROXY_MAX_HEADER_BYTES` | `8192` | HTTP header cap. |

## Run locally

```bash
export SANDBOX_EGRESS_AUTH_SECRET="$(openssl rand -hex 32)"
EGRESS_PROXY_HOST=127.0.0.1 pnpm proxy:egress
```

## Docker

`deploy/compose.yaml` builds this image, drops all capabilities, sets
`no-new-privileges`, uses a read-only root filesystem, applies memory/CPU/PID
limits, publishes no ports, and attaches the container to
`agent-sec-lab-dev_sandbox-worker-net` (internal) plus
`sandbox-egress-net` (outbound).

## Failure behavior

| Condition | Response |
| --------- | -------- |
| Missing/malformed/expired/tampered grant | `407` |
| Host/port/IP policy mismatch, replay | `403` |
| No pinned address reachable | `502` |
| CONNECT timeout | `504` |
| Malformed CONNECT or proxy-chain syntax | `400` |
| Non-CONNECT request | `405` |

Response bodies are empty; failure details stay in the proxy's stderr log and
never reach the worker's structured result.
