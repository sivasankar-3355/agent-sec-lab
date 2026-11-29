# Security Remediation — Phases 1–6

This document records the remediation of the source-code security review
findings 1–8 and the Phase 6 limitations review (finding 9). It does not add
new deployment infrastructure and does not implement Phase 7 sandboxing.

## 1. Findings and root causes

| # | Finding | Root cause |
|---|---|---|
| 1 | STS workload impersonation | `/internal/token-issue` accepted a shared bootstrap secret plus a caller-supplied `workload` and `scopes`. The secret was not bound to an identity, so any holder could request any workload. |
| 2 | User auth fell back to workload auth | `createApp` used `deps.security.userAuth ?? deps.security.authn`, so an RS256 workload verifier could authenticate user-facing routes when user auth was missing. |
| 3 | Signing key not process-isolated | `buildSecurityProviders` built the issuer whenever any process had `STS_PRIVATE_KEY`; the same function also built user auth whenever `USER_JWT_SECRET` was present. No role check existed. |
| 4 | No concrete `SecretProvider` | The normal application used `MissingSecretProvider`, so `WORKLOAD_BOOTSTRAP` could never be retrieved. |
| 5 | `knowledge.index` mismatch | The action was allowed to `a2a:knowledge` in `ACTIONS_BY_AUDIENCE` but absent from `RUN_ACTIONS`, so it could never be delegated even though the tool, policy and memory operation existed. |
| 6 | No run-level Qdrant filter | Retrieval applied owner/tenant filters only. Run-scoped documents from another run of the same owner/tenant could be candidates, and MongoDB document reads had no run boundary. |
| 7 | Memory/DB boundary review | The Memory Service was centralized, but the review asked for explicit verification and documentation of the in-process limitation. |
| 8 | Tool Broker review | The centralized broker was already the only tool path; this remediation verifies and documents the enforcement points. |
| 9 | Phase 6 limitations | Breakers/limits are process-local, cancellation is cooperative, LLM calls are budgeted rather than tokens, and run tokens can expire before a run budget. |

## 2. Files modified

Created:

- `src/security/roles.ts` — explicit process roles.
- `src/security/secrets.ts` — role-scoped `EnvSecretProvider` and startup validation.
- `tests/security/key-separation.test.ts`
- `tests/unit/authorization-map.test.ts`
- `docs/security-remediation-1-6.md`

Modified:

- `src/security/audience.ts` — workload credentials/scopes/audiences, `knowledge.index` in `RUN_ACTIONS`.
- `src/security/build.ts` — role-enforced key separation and secret provider.
- `src/security/protocols.ts`, `src/security/jwt-issuer.ts` — workload token audiences.
- `src/sts/router.ts` — workload-specific bootstrap, scope/audience validation, trusted-run binding.
- `src/sts/main.ts` — STS role plus startup secret validation.
- `src/a2a/sts.ts` — bootstrap token request no longer names a workload.
- `src/api/main.ts`, `src/orchestrator/main.ts`, `src/agents/boot.ts` — process roles and role-scoped secrets.
- `src/api/app.ts` — removed the user-auth fallback.
- `src/api/auth.ts`, `src/api/routers/contract.ts` — verified expiry on the principal context.
- `src/agents/memory.ts`, `src/agents/knowledge/handler.ts` — expiry check and run isolation.
- `src/agents/tool-actor.ts`, `src/security/tools/types.ts`, `src/security/tools/broker.ts` — token expiry enforcement.
- `src/agents/orchestrator/handler.ts` — expired run grant stops the run.
- `src/agents/tool-operation.ts`, `src/agents/tool-executor.ts` — operations receive only `findings`/`reports`.
- `src/db/knowledge.ts`, `src/db/knowledge-contract.ts` — mandatory run filter.
- `src/db/repositories/contracts.ts`, `src/db/repositories/mongo.ts` — MongoDB document isolation.
- `policies/v1/authz.rego` — no change required; it already had the `knowledge.index`
  operation rule. The mapping is now reachable.
- Tests and `.env.example`.
- `docs/phase2-authorization.md`, `docs/phase4-memory-context-security.md`,
  `docs/phase6-resilience.md` — notes aligned with this remediation.

## 3. Changes by finding

### 3.1 STS workload identity (finding 1)

- `/internal/token-issue` no longer accepts `workload` in the body. The body is
  `{ scopes?, audiences? }` and is strict.
- The STS compares the presented `x-bootstrap` credential against every
  configured workload credential using SHA-256 + `timingSafeEqual`. The
  credential that matches identifies the workload. If two workloads are
  configured with the same credential, issuance fails closed as ambiguous.
- Requested scopes must be a subset of `WORKLOAD_SCOPES[workload]`.
- Requested audiences must be a subset of `WORKLOAD_AUDIENCES[workload]`
  (currently `sts`).
- Workload tokens carry `aud: ["sts"]`; `requireWorkload` also checks this.
- A credential for the gateway can only obtain a gateway token. Asking for an
  orchestrator scope returns 403, and selecting `workload: "orchestrator"` is
  rejected as an unknown request field.
- `token-mint` derives user, tenant and canonical targets from the trusted run
  record. Requested targets must match exactly; requested actions must be in
  the code-owned `RUN_ACTIONS`.
- `token-exchange` re-verifies the run token, requires it to be gateway-minted,
  reloads the trusted run record, and re-checks user, tenant, targets, action
  ceiling, terminal state and child audience.
- Workload tokens remain short-lived RS256 tokens.

### 3.2 User authentication separation (finding 2)

`src/api/app.ts` now uses only `deps.security.userAuth` for `/api/v1` routes. If
it is absent, every protected route returns 401. The workload verifier
(`security.authn`) is never consulted for human authentication. User tokens are
still HS256 with `USER_JWT_SECRET`; workload tokens are RS256 with the STS key.

### 3.3 Signing-key isolation (finding 3)

`buildSecurityProviders(config, log, role, env?)` now takes an explicit role:

| Role | May load | Must not load |
|---|---|---|
| `api` | `USER_JWT_SECRET`, STS public key(s) | `STS_PRIVATE_KEY` |
| `orchestrator` | STS public key(s) | `STS_PRIVATE_KEY`, `USER_JWT_SECRET` |
| `worker` | STS public key(s) | `STS_PRIVATE_KEY`, `USER_JWT_SECRET` |
| `sts` | `STS_PRIVATE_KEY`, STS public key(s) | `USER_JWT_SECRET` |

Invalid combinations throw at startup. The entrypoints declare their role in
code; `PROCESS_ROLE` is accepted as an additional deployment guard and must
match. The STS role also requires a private key.

### 3.4 SecretProvider (finding 4)

`src/security/secrets.ts` adds `EnvSecretProvider`:

- reads only names allowed for the process role;
- rejects a disallowed name, a missing value or an empty value;
- never logs the value;
- exposes `requireSecrets()` for startup validation.

`src/sts/main.ts` validates the gateway and orchestrator bootstrap credentials
before listening. The gateway and orchestrator fail startup if their own
credential is missing or role-disallowed. A later production secret manager can
implement the same `SecretProvider` interface.

### 3.5 `knowledge.index` (finding 5)

`knowledge.index` is now part of the fixed run action set and remains permitted
only for `a2a:knowledge`. It is not granted to recon or report, and the OPA
operation rule and tool registry already required it. Default deny is
unchanged.

### 3.6 Qdrant and MongoDB run isolation (finding 6)

- Qdrant `VectorSearchFilter` now has a mandatory `runId` field semantic. The
  adapter always builds a run condition: shared documents (`run_id` absent) or
  the exact run; without a run, shared documents only.
- The filter is mandatory at the `KnowledgeVectorStore.search` boundary; a
  caller cannot omit it or remove conditions.
- `MemoryService` derives the run from the verified operation actor only. It
  never reads a run from search input.
- MongoDB `DocumentsRepository.get` takes a matching
  `DocumentIsolation` and applies owner/tenant/run predicates in the query.
- `MemoryService` re-checks owner/tenant/run in code after retrieval.
- Indexing another run's document is a 403, not a silent skip.
- Shared knowledge (no `run_id`) remains intentionally accessible to matching
  owner/tenant callers; run-specific documents do not leak across runs.

## 4. Final STS workload-to-credential mapping

| Workload | Credential |
|---|---|
| gateway | `WORKLOAD_BOOTSTRAP_GATEWAY` |
| orchestrator | `WORKLOAD_BOOTSTRAP_ORCHESTRATOR` |
| recon | `WORKLOAD_BOOTSTRAP_RECON` |
| knowledge | `WORKLOAD_BOOTSTRAP_KNOWLEDGE` |
| report | `WORKLOAD_BOOTSTRAP_REPORT` |

Only the gateway and orchestrator currently use the flow; worker secrets are
listed for completeness and are not readable by worker processes.

## 5. Final workload-to-scope mapping

| Workload | STS-issued scopes |
|---|---|
| gateway | `internal:token-mint` |
| orchestrator | `internal:token-exchange`, `a2a:tasks/send`, `a2a:tasks/get`, `a2a:tasks/cancel`, `a2a:message/send` |
| recon | none |
| knowledge | none |
| report | none |

All workload tokens are minted with audience `sts`. Workers receive run/child
tokens for A2A; they never call the STS themselves.

## 6. Final process-to-signing-key access mapping

| Process | `USER_JWT_SECRET` | `STS_PRIVATE_KEY` | STS public key | Bootstrap secrets |
|---|---|---|---|---|
| API gateway | yes | no | yes | gateway only |
| Orchestrator | no | no | yes | orchestrator only |
| Worker | no | no | yes | none |
| STS | no | yes | yes | all five |

## 7. SecretProvider implementation and configuration

```dotenv
# Gateway process
USER_JWT_SECRET=...
STS_PUBLIC_KEY=...
WORKLOAD_BOOTSTRAP_GATEWAY=...

# Orchestrator process
STS_PUBLIC_KEY=...
WORKLOAD_BOOTSTRAP_ORCHESTRATOR=...

# Worker process
STS_PUBLIC_KEY=...

# STS process
STS_PRIVATE_KEY=...
STS_PUBLIC_KEY=...
WORKLOAD_BOOTSTRAP_GATEWAY=...
WORKLOAD_BOOTSTRAP_ORCHESTRATOR=...
```

Run each process with its own environment. A shared `.env` containing both
`USER_JWT_SECRET` and `STS_PRIVATE_KEY` now fails startup for every role, which
is intentional.

## 8. Final action-to-workload authorization mapping

`RUN_ACTIONS` (the fixed run grant) is:

| Action | Child audience | Tool |
|---|---|---|
| `run.start` | gateway → orchestrator | none |
| `recon.run` | `a2a:recon` | `recon.snapshot` |
| `knowledge.search` | `a2a:knowledge` | `knowledge.search` |
| `knowledge.index` | `a2a:knowledge` | `knowledge.index` |
| `report.generate` | `a2a:report` | `report.generate` |

The orchestrator narrows the run grant through `ACTIONS_BY_AUDIENCE` when it
exchanges for a child token. No child can receive an action belonging to
another audience.

## 9. Qdrant tenant/run isolation design

```text
Qdrant filter:
  must: tenant_id == caller tenant (or tenant absent)
  must: owner_user_id == caller user (or ownerless if allowed)
  must: nested run filter
          run_id absent
          OR run_id == verified run id

Mongo documents.get:
  _id == docId
  AND owner/tenant/run predicates matching the vector filter
```

- Shared knowledge: ingested without `run_id`; visible to matching
  owner/tenant callers.
- Run memory/document: ingested with `run_id`; visible only to a verified
  operation actor on that same run, plus shared knowledge.
- API knowledge search has no run context and therefore sees shared knowledge
  only.
- Legacy Qdrant points that predate `run_id` payloads are treated as shared;
  re-indexing is required for historical run data.

## 10. Memory Service and Tool Broker enforcement review

Memory:

- `Repositories` still exposes only operational stores (`runs`, `users`,
  `tasks`, `findings`, `reports`).
- Memory-owned MongoDB/Qdrant stores are created only by `createMemoryStores`
  and held privately by `MemoryService`.
- `WorkerContext` remains `{ log, audit, tools }`.
- Code-owned tool operations receive only `findings` and `reports`; they cannot
  reach memory repositories.
- Every memory operation still authorizes through OPA and applies owner,
  tenant, run/agent and expiry checks.
- **Limitation:** this is an in-process module. A fully compromised worker
  process can use its Mongo/Qdrant clients directly; the boundary is structural
  and authorization-based, not process isolation.

Tool Broker:

- All agent tool calls go through `ToolBroker.execute`; handlers expose no
  executor.
- The authenticated workload identity and task binding determine the calling
  agent; model output cannot set it.
- OPA runs before execution and any OPA error is a denial.
- The registry is sealed and per-agent; callers cannot add tools, permissions,
  handlers or operations.
- `LocalToolExecutor` is constructed only in `tooling.ts`; no agent interface
  exposes it.
- The sandbox remains the fail-closed `UnavailableSandboxProvider`.
- Tool execution now also checks verified token expiry and caps the tool
  deadline by the remaining run and token lifetime.

## 11. Remaining limitations

- Circuit breakers and tool rate/concurrency limits remain process-local.
- Cancellation/timeouts are cooperative; an adapter that ignores the signal may
  finish later.
- LLM calls are budgeted, not tokens; `ModelProvider` exposes no usage metadata.
- Run budgets may be configured up to 24h while run tokens default to 30m. A
  run whose grant expires now fails closed with `run_token_expired`; token
  renewal/rotation is future work.
- Workload tokens are also short-lived. A long-lived gateway/orchestrator
  process needs credential/token renewal (future infrastructure/identity work).
- Legacy Qdrant points without `run_id`/owner/tenant payload require re-index.
- MongoDB still has a global unique `contentHash` index. Two runs cannot each
  ingest byte-identical content; the second ingest is deduplicated and returns
  no doc id. This is a pre-existing dedupe design, not a run-isolation bypass.

- User JWTs still lack a tenant claim; tenant-scoped work uses trusted run or
  workload context.
- The Memory Service is not a process isolation boundary.
- Production secret storage (Vault/KMS/Secrets Manager) is not integrated yet;
  `EnvSecretProvider` is the current concrete implementation.

## 12. Verification

```
pnpm typecheck   # pass
pnpm lint        # pass
pnpm build       # pass
pnpm test        # 230 tests / 25 files, pass
```

New coverage includes workload-credential impersonation attempts, scope and
audience ceilings, role/key separation, missing-secret fail-closed behavior,
the removed user-auth fallback, `knowledge.index` mapping, run-scoped document
isolation, MongoDB document isolation, and authorization-context expiry.

## 13. Issues that could not be resolved here

No finding remains unresolved in code. The following are intentionally deferred
to later infrastructure/Phase 7 work, not code defects:

- distributed circuit breakers, distributed tool rate limits;
- process/OS sandboxing and network isolation;
- production secret-manager integration;
- token renewal for runs longer than the run-token TTL;
- legacy data re-indexing.
