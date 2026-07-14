/**
 * The unified Niyam SDK for Node.js. Embed the centrally-governed AI action gate
 * in your own agent code: enroll once, then wrap `dispatch` around your
 * tool-dispatch layer. Enforcement is deterministic and in-process; policy is
 * pulled from the control plane and can never be overridden locally.
 */

/** The outcome of a guarded tool dispatch. */
export interface Decision {
  /** Whether the tool call may proceed. */
  allowed: boolean
  /** The recorded verdict (`permit` / `refuse`). */
  verdict: string
  /** Human-readable reason. */
  reason: string
  /** The capability token id involved. */
  tokenId: string
  /** The subject DID. */
  subject: string
  /** The audit chain length after recording this decision. */
  auditIndex: number
}

/** A single granted capability scope. */
export interface Scope {
  action: string
  resource?: string
}

/** A parsed, unverified view of a capability token, for display at the edge. */
export interface TokenView {
  tokenId: string
  issuer: string
  subject: string
  scopes: Scope[]
  notBefore: string
  expiresAt: string
  layers: number
}

/** Parse and summarize a capability token without verifying it. */
export function inspectToken(tokenJson: string): TokenView

/**
 * A pointer to a governed Niyam gateway. Configure your OpenAI/Anthropic-compatible
 * model client with it so model calls, content safety and budgets are enforced
 * centrally rather than re-implemented per app.
 */
export class Gateway {
  constructor(baseUrl: string, clientKey: string)
  readonly baseUrl: string
  /** The base URL to set on an OpenAI-compatible client. */
  openaiBaseUrl(): string
  /** The `Authorization` header value carrying the governed client key. */
  authorization(): string
  /** Headers to attach to every governed model request. */
  headers(): Record<string, string>
}

/** The embedded governed gate. Wrap `dispatch` around your tool-dispatch layer once. */
export class GovernedGate {
  /**
   * Enroll to the control plane and build the in-process gate. Blocks until
   * policy, issuer and revocations are pulled.
   */
  static enroll(
    server: string,
    enrollmentToken: string,
    nodeName: string,
    hybrid?: boolean,
    keypairPath?: string,
    syncIntervalSeconds?: number
  ): GovernedGate

  /** Guard one tool call. The call may proceed only if `decision.allowed`. */
  dispatch(token: string, action: string, resource?: string): Decision

  /** Pull the latest policy + revocations now; returns whether the gate updated. */
  refresh(): boolean

  /** Push the current signed audit chain to the control plane now. */
  flushAudit(): void

  /** Verify the SDK's own audit chain locally. */
  verifyAudit(): boolean

  /** The audit chain as JSONL (one signed entry per line). */
  exportAuditJsonl(): string

  /** Number of recorded decisions. */
  auditLen(): number

  readonly nodeId: string
  readonly issuerDid: string
  readonly server: string
  readonly policyVersion: string
}
