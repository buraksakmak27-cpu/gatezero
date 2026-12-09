/**
 * Cryptographic approval store (in-memory).
 *
 * An approval is bound to exactly one call: server + tool + SHA-256 of the
 * canonical (RFC 8785) arguments, valid until `expiresAt`, usable once.
 *
 * - Approvers only ever see `redactedArguments`; raw arguments are hashed
 *   and then dropped, never stored.
 * - `consumeApproval` is synchronous, so check-and-consume is atomic on the
 *   JS event loop: two concurrent consumers can never both succeed.
 * - A consume attempt with a mismatched server/tool/arguments revokes the
 *   approval (fail-closed): it was granted for a different call.
 */
import { randomBytes, timingSafeEqual } from "node:crypto";
import { z } from "zod";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { TaintSourcesSchema, type TaintSource } from "../ifc/session.js";

export type ApprovalStatus = "pending" | "approved" | "denied" | "expired" | "consumed" | "revoked";
export type WaitOutcome = "approved" | "denied" | "expired";

export const APPROVAL_ID_PATTERN = /^[0-9a-f]{32}$/;
export const MAX_TTL_SECONDS = 3600;

export interface ApprovalDecisionInfo {
  readonly decision: "approve" | "deny";
  readonly approverId: string;
  readonly comment?: string | undefined;
  readonly decidedAt: number;
}

/** Public view: safe for humans and APIs (no raw arguments, no argsHash). */
export interface ApprovalView {
  readonly approvalId: string;
  readonly server: string;
  readonly tool: string;
  readonly redactedArguments: unknown;
  readonly reason: string;
  readonly ruleId: string;
  readonly agentId?: string | undefined;
  readonly userId?: string | undefined;
  readonly status: ApprovalStatus;
  readonly createdAt: number;
  readonly expiresAt: number;
  readonly decision?: ApprovalDecisionInfo | undefined;
  readonly consumedAt?: number | undefined;
  /** Cost of a metered call (integer minor units), shown to approvers. */
  readonly spend?: ApprovalSpend | undefined;
  /**
   * IFC one-shot declassification: the call comes from a tainted session and
   * needs a trusted context. Lists where the untrusted data came from, so the
   * approver can judge whether it could have steered this call.
   */
  readonly declassification?: ApprovalDeclassification | undefined;
}

export interface ApprovalDeclassification {
  readonly taintSources: readonly TaintSource[];
}

export interface ApprovalSpend {
  readonly amountMinor: number;
  readonly currency: string;
}

/** Full record, including the binding hash (for the gateway and audit). */
export interface ApprovalRecord extends ApprovalView {
  readonly argsHash: string;
}

export type ApprovalErrorCode = "INVALID_REQUEST" | "CAPACITY_EXCEEDED";

export class ApprovalError extends Error {
  override readonly name = "ApprovalError";
  readonly code: ApprovalErrorCode;
  constructor(code: ApprovalErrorCode, message: string) {
    super(message);
    this.code = code;
  }
}

export interface CreateApprovalInput {
  readonly server: string;
  readonly tool: string;
  /** Raw arguments: hashed for binding, never stored or shown. */
  readonly arguments: unknown;
  /** Redacted copy shown to human approvers. */
  readonly redactedArguments: unknown;
  readonly ttlSeconds: number;
  readonly reason: string;
  readonly ruleId: string;
  readonly agentId?: string | undefined;
  readonly userId?: string | undefined;
  readonly spend?: ApprovalSpend | undefined;
  readonly declassification?: ApprovalDeclassification | undefined;
}

export interface DecideInput {
  readonly decision: "approve" | "deny";
  readonly approverId: string;
  readonly comment?: string | undefined;
}

export interface ConsumeInput {
  readonly server: string;
  readonly tool: string;
  readonly arguments: unknown;
}

export type DecideResult =
  | { readonly ok: true; readonly approval: ApprovalView }
  | { readonly ok: false; readonly code: "NOT_FOUND" | "EXPIRED" | "ALREADY_DECIDED" | "INVALID_INPUT"; readonly reason: string };

export type ConsumeFailureCode =
  | "NOT_FOUND"
  | "NOT_APPROVED"
  | "EXPIRED"
  | "SERVER_MISMATCH"
  | "TOOL_MISMATCH"
  | "ARGS_MISMATCH"
  | "ALREADY_CONSUMED";

export type ConsumeResult =
  | { readonly ok: true; readonly approval: ApprovalRecord }
  | { readonly ok: false; readonly code: ConsumeFailureCode; readonly reason: string };

export type ApprovalEvent =
  | { readonly type: "created"; readonly approval: ApprovalView }
  | { readonly type: "decided"; readonly approval: ApprovalView }
  | { readonly type: "expired"; readonly approval: ApprovalView }
  | { readonly type: "consumed"; readonly approval: ApprovalView }
  | { readonly type: "revoked"; readonly approval: ApprovalView };

export interface ApprovalStoreOptions {
  /** Clock in epoch milliseconds. Defaults to `Date.now`. */
  readonly now?: () => number;
  /** Maximum number of simultaneously pending requests (default 1000). */
  readonly maxPending?: number;
}

const NameSchema = z.string().min(1).max(256);
const CreateInputSchema = z.strictObject({
  server: NameSchema,
  tool: NameSchema,
  arguments: z.unknown(),
  redactedArguments: z.unknown(),
  ttlSeconds: z.number().int().min(1).max(MAX_TTL_SECONDS),
  reason: z.string().max(1024),
  ruleId: NameSchema,
  agentId: NameSchema.optional(),
  userId: NameSchema.optional(),
  spend: z
    .strictObject({
      amountMinor: z.number().refine(Number.isSafeInteger).refine((n) => n >= 0),
      currency: z.string().regex(/^[A-Z]{3}$/),
    })
    .optional(),
  declassification: z.strictObject({ taintSources: TaintSourcesSchema.min(1) }).optional(),
});
const DecideInputSchema = z.strictObject({
  decision: z.enum(["approve", "deny"]),
  approverId: z.string().min(1).max(128),
  comment: z.string().max(1000).optional(),
});

interface MutableApproval {
  readonly approvalId: string;
  readonly server: string;
  readonly tool: string;
  readonly argsHash: string;
  readonly redactedArguments: unknown;
  readonly reason: string;
  readonly ruleId: string;
  readonly agentId?: string | undefined;
  readonly userId?: string | undefined;
  readonly spend?: ApprovalSpend | undefined;
  readonly declassification?: ApprovalDeclassification | undefined;
  readonly createdAt: number;
  readonly expiresAt: number;
  status: ApprovalStatus;
  decision?: ApprovalDecisionInfo | undefined;
  consumedAt?: number | undefined;
}

/** Constant-time equality of two lowercase-hex SHA-256 digests. */
export function hashesEqual(a: string, b: string): boolean {
  const left = Buffer.from(a, "hex");
  const right = Buffer.from(b, "hex");
  if (left.length !== 32 || right.length !== 32) return false;
  return timingSafeEqual(left, right);
}

/** Binding hash of tool arguments (same function the gateway must use). */
export function computeArgsHash(args: unknown): string {
  return sha256Hex(canonicalJson(args));
}

function deepFreeze<T>(value: T): T {
  if (typeof value === "object" && value !== null && !Object.isFrozen(value)) {
    Object.freeze(value);
    for (const key of Reflect.ownKeys(value)) deepFreeze((value as Record<PropertyKey, unknown>)[key]);
  }
  return value;
}

const MAX_TIMER_MS = 2_147_483_647;

export class ApprovalStore {
  readonly #records = new Map<string, MutableApproval>();
  readonly #waiters = new Map<string, Set<(outcome: WaitOutcome) => void>>();
  readonly #listeners = new Set<(event: ApprovalEvent) => void>();
  readonly #now: () => number;
  readonly #maxPending: number;

  constructor(options: ApprovalStoreOptions = {}) {
    this.#now = options.now ?? Date.now;
    this.#maxPending = options.maxPending ?? 1000;
  }

  // -------------------------------------------------------------------------
  // Create / read
  // -------------------------------------------------------------------------

  /** @throws ApprovalError on invalid input, uncanonicalizable arguments or capacity. */
  createRequest(input: CreateApprovalInput): ApprovalView {
    const parsed = CreateInputSchema.safeParse(input);
    if (!parsed.success) {
      throw new ApprovalError("INVALID_REQUEST", `Invalid approval request: ${parsed.error.issues[0]?.message ?? "invalid"}`);
    }
    const valid = parsed.data;

    let argsHash: string;
    let redactedArguments: unknown;
    try {
      argsHash = computeArgsHash(valid.arguments);
      // Deep copy via canonical JSON: later caller mutation cannot alter what approvers see.
      redactedArguments = deepFreeze(JSON.parse(canonicalJson(valid.redactedArguments)) as unknown);
    } catch (err: unknown) {
      throw new ApprovalError("INVALID_REQUEST", `Arguments cannot be canonicalized: ${err instanceof Error ? err.message : String(err)}`);
    }

    if (this.listPending().length >= this.#maxPending) {
      throw new ApprovalError("CAPACITY_EXCEEDED", `Too many pending approvals (max ${this.#maxPending})`);
    }

    const now = this.#now();
    const record: MutableApproval = {
      approvalId: randomBytes(16).toString("hex"),
      server: valid.server,
      tool: valid.tool,
      argsHash,
      redactedArguments,
      reason: valid.reason,
      ruleId: valid.ruleId,
      agentId: valid.agentId,
      userId: valid.userId,
      ...(valid.spend !== undefined ? { spend: Object.freeze({ ...valid.spend }) } : {}),
      ...(valid.declassification !== undefined ? { declassification: deepFreeze(structuredClone(valid.declassification)) } : {}),
      createdAt: now,
      expiresAt: now + valid.ttlSeconds * 1000,
      status: "pending",
    };
    this.#records.set(record.approvalId, record);
    const view = this.#view(record);
    this.#emit({ type: "created", approval: view });
    return view;
  }

  get(approvalId: string): ApprovalView | undefined {
    const record = this.#records.get(approvalId);
    if (record === undefined) return undefined;
    this.#refresh(record);
    return this.#view(record);
  }

  /** Pending, unexpired requests, oldest first. */
  listPending(): ApprovalView[] {
    const out: ApprovalView[] = [];
    for (const record of this.#records.values()) {
      this.#refresh(record);
      if (record.status === "pending") out.push(this.#view(record));
    }
    return out.sort((a, b) => a.createdAt - b.createdAt);
  }

  // -------------------------------------------------------------------------
  // Decide
  // -------------------------------------------------------------------------

  decide(approvalId: string, input: DecideInput): DecideResult {
    const parsed = DecideInputSchema.safeParse(input);
    if (!parsed.success) {
      return { ok: false, code: "INVALID_INPUT", reason: parsed.error.issues[0]?.message ?? "Invalid decision" };
    }
    const record = this.#records.get(approvalId);
    if (record === undefined) return { ok: false, code: "NOT_FOUND", reason: "Unknown approval id" };
    this.#refresh(record);
    if (record.status === "expired") return { ok: false, code: "EXPIRED", reason: "Approval request has expired" };
    if (record.status !== "pending") {
      return { ok: false, code: "ALREADY_DECIDED", reason: `Approval request is already ${record.status}` };
    }

    const { decision, approverId, comment } = parsed.data;
    record.decision = Object.freeze({ decision, approverId, comment, decidedAt: this.#now() });
    record.status = decision === "approve" ? "approved" : "denied";
    const view = this.#view(record);
    this.#emit({ type: "decided", approval: view });
    this.#notify(record.approvalId, decision === "approve" ? "approved" : "denied");
    return { ok: true, approval: view };
  }

  // -------------------------------------------------------------------------
  // Consume (single-use, atomic)
  // -------------------------------------------------------------------------

  consumeApproval(approvalId: string, call: ConsumeInput): ConsumeResult {
    const record = typeof approvalId === "string" ? this.#records.get(approvalId) : undefined;
    if (record === undefined) return { ok: false, code: "NOT_FOUND", reason: "Unknown approval id" };

    if (record.status === "consumed") {
      return { ok: false, code: "ALREADY_CONSUMED", reason: "Approval was already used (replay rejected)" };
    }
    this.#refresh(record);
    if (record.status === "expired") return { ok: false, code: "EXPIRED", reason: "Approval has expired" };
    if (record.status !== "approved") {
      return { ok: false, code: "NOT_APPROVED", reason: `Approval is ${record.status}, not approved` };
    }

    if (call.server !== record.server) {
      this.#revoke(record);
      return { ok: false, code: "SERVER_MISMATCH", reason: "Approval was granted for a different server" };
    }
    if (call.tool !== record.tool) {
      this.#revoke(record);
      return { ok: false, code: "TOOL_MISMATCH", reason: "Approval was granted for a different tool" };
    }
    let argsHash: string;
    try {
      argsHash = computeArgsHash(call.arguments);
    } catch {
      this.#revoke(record);
      return { ok: false, code: "ARGS_MISMATCH", reason: "Arguments cannot be canonicalized" };
    }
    if (!hashesEqual(argsHash, record.argsHash)) {
      this.#revoke(record);
      return { ok: false, code: "ARGS_MISMATCH", reason: "Arguments differ from the approved arguments" };
    }

    // No await between the checks above and this transition: atomic.
    record.status = "consumed";
    record.consumedAt = this.#now();
    const full = this.#record(record);
    this.#emit({ type: "consumed", approval: this.#view(record) });
    return { ok: true, approval: full };
  }

  // -------------------------------------------------------------------------
  // Waiting
  // -------------------------------------------------------------------------

  /**
   * Resolve as soon as the request is decided. Resolves "expired" when the
   * TTL or `timeoutMs` elapses, when `signal` aborts, or if the id is unknown
   * or no longer pending-or-approved. Never rejects; always cleans up its
   * timer and abort listener.
   */
  waitForDecision(approvalId: string, timeoutMs: number, signal?: AbortSignal): Promise<WaitOutcome> {
    const record = this.#records.get(approvalId);
    if (record === undefined) return Promise.resolve("expired");
    this.#refresh(record);
    if (record.status !== "pending") return Promise.resolve(outcomeOf(record.status));
    if (signal?.aborted === true) return Promise.resolve("expired");

    const ttlRemaining = record.expiresAt - this.#now() + 1;
    const requested = Number.isFinite(timeoutMs) ? Math.max(0, timeoutMs) : 0;
    const delay = Math.min(requested, Math.max(0, ttlRemaining), MAX_TIMER_MS);

    return new Promise<WaitOutcome>((resolvePromise) => {
      let settled = false;
      let waiters = this.#waiters.get(approvalId);
      if (waiters === undefined) {
        waiters = new Set();
        this.#waiters.set(approvalId, waiters);
      }
      const set = waiters;

      const finish = (outcome: WaitOutcome): void => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", onAbort);
        set.delete(finish);
        if (set.size === 0) this.#waiters.delete(approvalId);
        resolvePromise(outcome);
      };
      const onAbort = (): void => finish("expired");
      const timer = setTimeout(() => {
        this.#refresh(record);
        finish(record.status === "pending" ? "expired" : outcomeOf(record.status));
      }, delay);

      set.add(finish);
      signal?.addEventListener("abort", onAbort, { once: true });
    });
  }

  /** Number of outstanding waitForDecision() calls (for leak checks). */
  get waiterCount(): number {
    let n = 0;
    for (const set of this.#waiters.values()) n += set.size;
    return n;
  }

  // -------------------------------------------------------------------------
  // Events & housekeeping
  // -------------------------------------------------------------------------

  /** Subscribe to lifecycle events. Listener errors are swallowed. Returns unsubscribe. */
  subscribe(listener: (event: ApprovalEvent) => void): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  /**
   * Drop finished records (denied / expired / consumed / revoked) older than
   * `olderThanMs`. A replay of a pruned approval fails with NOT_FOUND.
   */
  prune(olderThanMs: number): number {
    const cutoff = this.#now() - olderThanMs;
    let removed = 0;
    for (const [id, record] of this.#records) {
      this.#refresh(record);
      if (record.status !== "pending" && record.status !== "approved" && record.expiresAt < cutoff) {
        this.#records.delete(id);
        removed++;
      }
    }
    return removed;
  }

  // -------------------------------------------------------------------------
  // Internals
  // -------------------------------------------------------------------------

  /** Lazily expire pending/approved records whose TTL has passed. */
  #refresh(record: MutableApproval): void {
    if ((record.status === "pending" || record.status === "approved") && this.#now() > record.expiresAt) {
      record.status = "expired";
      this.#emit({ type: "expired", approval: this.#view(record) });
      this.#notify(record.approvalId, "expired");
    }
  }

  #revoke(record: MutableApproval): void {
    record.status = "revoked";
    this.#emit({ type: "revoked", approval: this.#view(record) });
  }

  #notify(approvalId: string, outcome: WaitOutcome): void {
    const set = this.#waiters.get(approvalId);
    if (set === undefined) return;
    for (const finish of [...set]) finish(outcome);
  }

  #emit(event: ApprovalEvent): void {
    for (const listener of this.#listeners) {
      try {
        listener(event);
      } catch {
        // A broken listener must never break approval state transitions.
      }
    }
  }

  #view(r: MutableApproval): ApprovalView {
    return Object.freeze({
      approvalId: r.approvalId,
      server: r.server,
      tool: r.tool,
      redactedArguments: r.redactedArguments,
      reason: r.reason,
      ruleId: r.ruleId,
      agentId: r.agentId,
      userId: r.userId,
      status: r.status,
      createdAt: r.createdAt,
      expiresAt: r.expiresAt,
      decision: r.decision,
      consumedAt: r.consumedAt,
      ...(r.spend !== undefined ? { spend: r.spend } : {}),
      ...(r.declassification !== undefined ? { declassification: r.declassification } : {}),
    });
  }

  #record(r: MutableApproval): ApprovalRecord {
    return Object.freeze({ ...this.#view(r), argsHash: r.argsHash });
  }
}

function outcomeOf(status: ApprovalStatus): WaitOutcome {
  switch (status) {
    case "approved":
      return "approved";
    case "denied":
      return "denied";
    case "pending":
    case "expired":
    case "consumed":
    case "revoked":
      return "expired";
    default: {
      const unreachable: never = status;
      throw new Error(`Unknown status ${String(unreachable)}`);
    }
  }
}
