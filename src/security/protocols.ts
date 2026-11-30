export interface AuthzResource {
  principal?: string;
  scopes?: readonly string[];
  runId?: string;
  taskId?: string;
  user?: string;
  agent?: string;
  audience?: readonly string[];
  /** Decision kind: which policy set applies (a2a / api / operation). */
  kind?: "api" | "a2a" | "operation";
  /** Calling workload identity ("orchestrator", "recon", "gateway", ...). */
  workload?: string;
  tenantId?: string;
  /** Approved run attributes, from the verified (signed) context. */
  approvedTargets?: readonly string[];
  approvedActions?: readonly string[];
  /** Requested (untrusted) intent, checked against approved attributes. */
  requestedAction?: string;
  /** Code-owned tool identifier; the model never supplies this. */
  requestedTool?: string;
  requestedTarget?: string;
  requestedRunId?: string;
  requestedDocIds?: readonly string[];
  requestedObject?: string;
  /** Server-side resource attributes (trusted by the enforcing agent). */
  resourceOwner?: string;
  resourceTenantId?: string;
}

export interface Decision {
  allowed: boolean;
  reason?: string;
  /** Policy rule that decided, when known. */
  rule?: string;
}

/**
 * A tool target after syntax canonicalization and (for hostnames) trusted DNS
 * resolution. `addresses` are the pinned A/AAAA results the sandbox must use;
 * `canonical` is the value checked against the run scope and the signed grant.
 *
 * This envelope is produced only by the trusted target resolver. Neither the
 * model nor a task body may construct or modify it.
 */
export interface ResolvedTarget {
  input: string;
  canonical: string;
  host: string;
  scheme?: string;
  port?: number;
  addresses: readonly string[];
  allowPrivate: boolean;
}

/**
 * Fixed execution constraints attached to a sandbox step. They are chosen by
 * code-owned operations, never by the model, and are re-validated at the
 * executor boundary. Redirects are forbidden and the worker must connect only
 * to the already-resolved `target.addresses`.
 */
export interface SandboxConstraints {
  maxRedirects: number;
  allowPrivate: boolean;
  /** The adapter must connect only to `target.addresses`, not re-resolve. */
  pinAddresses: boolean;
}

/**
 * Request parameters for the single supported sandbox operation. The request
 * deliberately carries no headers, proxy, Docker, shell or address-pinning
 * options: those are worker-owned, and the target addresses come from the
 * trusted `ResolvedTarget`.
 */
export interface HttpSnapshotRequest {
  method: "GET";
  timeoutMs: number;
  maxResponseBytes: number;
}

/** Typed HTTP snapshot execution step passed to the sandbox provider. */
export interface HttpSnapshotStep {
  operation: "http.snapshot";
  request: HttpSnapshotRequest;
  target: ResolvedTarget;
  constraints: SandboxConstraints;
}

/**
 * Closed set of sandbox operations. Extend this union when a new code-owned
 * operation is added; never widen it to accept arbitrary input.
 */
export type SandboxStep = HttpSnapshotStep;

/**
 * Worker response for a completed HTTP exchange. The body is intentionally not
 * returned; only the selected headers and its size are exposed. `statusCode`
 * is data, not an execution outcome: 4xx/5xx are successful snapshots.
 * `bodyTruncated` distinguishes a complete body from one the worker stopped
 * reading at `request.maxResponseBytes`.
 */
export interface HttpSnapshotResponse {
  target: string;
  statusCode: number;
  headers: Record<string, string>;
  /** Body bytes the worker read, never more than the requested limit. */
  bodySizeBytes: number;
  /** True when the response body continued past the configured size limit. */
  bodyTruncated: boolean;
  durationMs: number;
}

/**
 * Outcome of a sandbox step. HTTP status codes are never treated as
 * infrastructure failures; only transport, policy and worker problems are.
 * `reason` on failures is untrusted worker diagnostics and must not be
 * rendered to the agent or a user.
 */
export type SandboxResult =
  | { kind: "http_snapshot"; response: HttpSnapshotResponse }
  | { kind: "policy_rejected"; reason: string }
  | { kind: "network_error"; reason: string }
  | { kind: "timeout"; reason: string }
  | { kind: "worker_error"; reason: string }
  | { kind: "invalid_response"; reason: string };

/** Non-success sandbox outcomes. */
export type SandboxFailureKind = Exclude<SandboxResult["kind"], "http_snapshot">;
export type SandboxFailure = Extract<SandboxResult, { kind: SandboxFailureKind }>;

export interface Violation {
  rule: string;
  reason: string;
}

export interface EgressDecision {
  allowed: boolean;
  reason?: string;
}

export interface Secret {
  name: string;
  value: string;
}

export interface Signature {
  algorithm: string;
  value: string;
}

export interface Completion {
  text: string;
}

export interface AuditEvent {
  type: string;
  ts: string;
  traceId: string;
  principal?: string;
  runId?: string;
  taskId?: string;
  data?: Record<string, unknown>;
}

export interface AuthorizationProvider {
  authorize(action: string, resource: AuthzResource): Promise<Decision>;
}

/** Cooperative cancellation for a sandbox execution. */
export interface SandboxRunOptions {
  signal?: AbortSignal;
}

export interface SandboxProvider {
  run(step: SandboxStep, options?: SandboxRunOptions): Promise<SandboxResult>;
}

export interface PolicyProvider {
  evaluate(target: string, action: string, ruleRefs: readonly string[]): Promise<readonly Violation[]>;
}

export interface NetworkPolicyProvider {
  assertEgress(target: string): Promise<EgressDecision>;
}

export interface SecretProvider {
  get(name: string): Promise<Secret>;
}

export interface CryptoProvider {
  sign(data: Buffer): Promise<Signature>;
  verify(data: Buffer, signature: Signature, purpose: string): Promise<boolean>;
}

export interface EmbeddingProvider {
  embed(texts: readonly string[]): Promise<number[][]>;
}

export interface ModelProvider {
  complete(
    prompt: string,
    context: Record<string, unknown>,
    /** Cooperative deadline/cancellation for the provider call when supported. */
    options?: { signal?: AbortSignal; timeoutMs?: number },
  ): Promise<Completion>;
}

export interface TokenVerdict {
  valid: boolean;
  principal?: string;
  scopes?: readonly string[];
  reason?: string;
  context?: VerifiedContext;
}

export interface AuthTokenProvider {
  createToken(principal: string, scopes: readonly string[]): Promise<string>;
  verifyToken(token: string, options?: { audience?: string }): Promise<TokenVerdict>;
}

/**
 * Run-scoped authorization context carried by a verified token.
 * A workload/persona token (no run grant) has an empty `runId`, empty
 * `scopeTargets` and empty `permittedActions`; run tokens carry the full grant.
 * Field values come from the signed claims and are never trusted from request
 * bodies. `agent` (this receiver) and `caller` (the presenting workload) are
 * bound during verification, not supplied by the caller.
 */
export interface AuthorizationContext {
  userId: string;
  tenantId?: string;
  runId: string;
  scopeTargets: readonly string[];
  permittedActions: readonly string[];
  agent: string;
  audience: readonly string[];
  correlationId: string;
  issuedAt: string;
  expiresAt: string;
  nonce: string;
}

export interface VerifiedContext extends AuthorizationContext {
  caller: string;
  scopes: readonly string[];
  algorithm: string;
  keyId: string;
}

/** Per-hop permission gathered from the verified context. */
export type VerifiedCallContext = VerifiedContext;

export interface MintRunTokenInput {
  userId: string;
  tenantId?: string;
  runId: string;
  targets: readonly string[];
  actions: readonly string[];
  correlationId: string;
  scopes?: readonly string[];
}

export interface TokenExchangeRequest {
  audience: string;
  actions: readonly string[];
  actor?: string;
}

/**
 * Internal workload token service. Only the STS implements it (holds the
 * asymmetric private signing key); the gateway and workers never do.
 */
export interface TokenIssuer {
  /** `workload` is derived by the STS from the authenticated credential. */
  mintWorkloadToken(
    workload: string,
    scopes: readonly string[],
    audiences?: readonly string[],
  ): Promise<string>;
  mintRunToken(input: MintRunTokenInput): Promise<string>;
  exchangeRunToken(runToken: string, request: TokenExchangeRequest): Promise<string>;
}

/**
 * Requests a run-bound workload token from the STS. Implemented by the
 * gateway-side STS client; the STS serves it server-side.
 */
export interface RunTokenMinter {
  mintRun(input: MintRunTokenInput): Promise<string>;
}

/**
 * User authentication (API gateway only). User tokens are HS256 with a
 * dedicated symmetric secret and must NEVER be accepted as workload tokens or
 * vice versa.
 */
export interface UserAuthProvider extends AuthTokenProvider {
  mintUserToken(userId: string, scopes: readonly string[]): Promise<string>;
}

export interface AuditProvider {
  emit(event: AuditEvent): Promise<void>;
}
