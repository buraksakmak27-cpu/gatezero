/**
 * GateZero MCP gateway: the `tools/call` enforcement pipeline.
 *
 *   requestId -> redact args -> circuit breaker / kill-switch (or DENY)
 *     -> [delegation chain check] -> evaluatePolicy -> breaker.recordDecision
 *     -> audit "decision" (or DENY)
 *     deny             -> isError result, downstream never called
 *     allow            -> downstream -> scrub -> audit "execution_result"
 *     require_approval -> approval request -> audit "approval_requested"
 *                         -> wait -> denied/expired: isError
 *                                 -> approved: consume (bound to tool+args+TTL)
 *                                    -> audit "approval_granted" -> downstream
 *                                    -> scrub -> audit "execution_result"
 *
 * Delegation (v0.2): if the server has `require_delegation: true` or the call
 * carries `_meta.gatezero.delegation`, the chain must verify against the
 * trusted root keys (else DENY, audited). A valid chain only identifies who
 * is acting (rootPrincipal becomes the policy userId, the chain path is
 * audited); it never overrides a policy deny or skips an approval. It is
 * re-verified after a human approval, since it may expire during the wait.
 *
 * Information Flow Control (IFC): every MCP session has a SessionTaint that
 * starts "trusted". When a tool classified `untrusted_source` has been called
 * downstream, the session turns "untrusted" (one-way) BEFORE its output is
 * returned to the agent. The integrity goes into the policy context, so a
 * tool that `requires_trusted_context` is then denied (TAINT_VIOLATION) or
 * escalated to a one-shot human declassification (the approval request
 * carries the taint provenance; approving releases only that exact,
 * hash-bound call and leaves the session untrusted). Every audit entry and
 * receipt records the session's integrity and taint provenance.
 *
 * Accountability: the rule that authorized a call defines its reversibility
 * and accountable owner. For a successful compensable call the compensation
 * plan (compensating tool + arguments mapped from `$args` / `$result` +
 * expiry) is resolved and sealed into the `execution_result` audit entry
 * (hash only) and the signed receipt. A plan whose mapped arguments would
 * carry redacted or credential data is withheld (never sealed).
 *
 * Fail-closed: any audit write failure or unexpected error returns an
 * isError result and the call is never forwarded.
 */
import { randomUUID } from "node:crypto";
import { Server } from "@modelcontextprotocol/sdk/server/index.js";
import {
  CallToolRequestSchema,
  ListToolsRequestSchema,
  type CallToolRequest,
  type CallToolResult,
  type ListToolsRequest,
  type ListToolsResult,
} from "@modelcontextprotocol/sdk/types.js";
import type { AuditEvent } from "../audit/entry.js";
import { createRedactor, type RedactionConfig } from "../audit/redactor.js";
import type { ApprovalStore } from "../approval/store.js";
import type { ResolvedSecrets } from "../config/secrets.js";
import type { PublicVerificationKey, SigningKey } from "../audit/signing.js";
import { issueActionReceipt, receiptHash, resultForReceipt, type ActionReceipt } from "../receipts/receipt.js";
import { verifyDelegationChain } from "../delegation/verifier.js";
import { CircuitBreaker, type BreakerEvent } from "../limits/breaker.js";
import { BudgetLedger, formatMinor, type MandateLimit } from "../budget/ledger.js";
import { evaluatePolicy, type PolicyDecision } from "../policy/evaluator.js";
import { SessionTaint } from "../ifc/session.js";
import { accountabilityForRule, resolveCompensationPlan } from "../accountability/plan.js";
import type { Accountability, CompensationPlan, Reversibility } from "../accountability/types.js";
import { canonicalJson } from "../utils/canonical.js";
import type { LoadedPolicy } from "../policy/loader.js";
import type { DownstreamTools } from "./downstream.js";
import { createResponseScrubber, type Scrubber } from "./scrub.js";
import { VERSION } from "../version.js";

/** The subset of AuditLogger the gateway needs (eases testing). */
export interface AuditSink {
  /** Resolves with the written entry (its `seq` / `entryHash` link action receipts to the chain). */
  log(event: AuditEvent): Promise<unknown>;
  /** Ed25519 key of a signed audit log; used for action receipts unless `receiptSigner` is given. */
  readonly signer?: SigningKey | undefined;
}

/** Position of a written audit entry in the hash chain. */
interface AuditLink {
  readonly seq: number;
  readonly entryHash: string;
}

type AuditExtra = Partial<Pick<AuditEvent, "declassifiedBy" | "reversibility" | "accountability" | "compensationPlan">>;
type AuditFn = (eventType: AuditEvent["eventType"], reason: string, extra?: AuditExtra) => Promise<AuditLink | undefined>;

/** Accountability of one executed call (from its authorizing rule) plus its sealed plan, if any. */
interface ExecutedAccountability {
  readonly reversibility: Reversibility;
  readonly accountability?: Accountability | undefined;
  readonly plan?: CompensationPlan | undefined;
  /** Why a compensable call has no plan. */
  readonly planNote?: string | undefined;
}

/** Everything a receipt needs besides the call itself. */
interface ReceiptContext {
  readonly requestId: string;
  readonly decision: Extract<PolicyDecision, { effect: "allow" | "require_approval" }>;
  readonly approval?: ActionReceipt["approval"];
  readonly delegation?: DelegationSummary | undefined;
  /** Budget reservation to commit once the downstream call has been attempted. */
  readonly spend?: Spend | undefined;
  readonly reservationId?: string | undefined;
  /** Taint state of the calling session (tainted here if the tool is an untrusted source). */
  readonly session: SessionTaint;
  /** Approver who declassified this call out of a tainted session. */
  readonly declassifiedBy?: string | undefined;
}

/** Per-call state #enforce threads through to forwarding and receipts. */
type CallState = Omit<ReceiptContext, "decision" | "approval" | "declassifiedBy">;

export interface GatewayOptions {
  readonly loaded: LoadedPolicy;
  readonly serverId: string;
  readonly audit: AuditSink;
  readonly approvals: ApprovalStore;
  readonly downstream: DownstreamTools;
  readonly redaction: RedactionConfig;
  /** Resolved credentials of the downstream server: scrubbed from every response. */
  readonly secrets: ResolvedSecrets;
  /** Timeout for downstream tool calls (default 60s). */
  readonly downstreamTimeoutMs?: number;
  /** Clock for the evaluation context (default `new Date()`). */
  readonly now?: () => Date;
  /** Operational log sink. Must never be stdout (default: stderr). */
  readonly log?: (message: string) => void;
  /**
   * Interval between MCP progress notifications while a call waits for human
   * approval (default 10 000 ms). Keeps clients that reset their request
   * timeout on progress from giving up on long approvals.
   */
  readonly approvalProgressIntervalMs?: number;
  /** Trusted root keys for delegation chains. Without keys, any delegated or delegation-required call is denied. */
  readonly delegation?: DelegationOptions;
  /**
   * Circuit breaker / kill-switch. Defaults to one built from the policy's
   * `limits`, so limits are always enforced. Pass one to share it with the
   * approval server's kill-switch endpoints.
   */
  readonly breaker?: CircuitBreaker;
  /**
   * Key for signed action receipts. Defaults to the audit log's signer; with
   * neither, no receipts are issued (unchanged v0.1 behavior).
   */
  readonly receiptSigner?: SigningKey;
  /**
   * Budget ledger. Defaults to one built from the policy's `budget` block (none
   * without one). Pass one to share it with the approval server's /budget API.
   */
  readonly ledger?: BudgetLedger;
}

export interface DelegationOptions {
  readonly trustedRootKeys: readonly PublicVerificationKey[];
  /** Tolerated clock skew for token `issuedAt` (default 0). */
  readonly clockToleranceMs?: number;
}

/** Verified delegation summary recorded in audit entries. */
type DelegationSummary = NonNullable<AuditEvent["delegation"]>;

type DelegationCheck =
  | { readonly ok: true; readonly summary: DelegationSummary | undefined; readonly mandates: readonly MandateLimit[] }
  | { readonly ok: false; readonly reason: string };

/** Cost of a metered call (integer minor units). */
interface Spend {
  readonly amountMinor: number;
  readonly currency: string;
}

/** Outcome of the budget step for one call (computed synchronously, before any await). */
type BudgetGate =
  | { readonly kind: "unmetered" }
  | { readonly kind: "denied"; readonly reason: string; readonly spend?: Spend }
  | { readonly kind: "reserved"; readonly reservationId: string; readonly spend: Spend; readonly escalate: boolean };

/** Sends one MCP `notifications/progress` for the current request. */
export type ProgressReporter = (progress: number, message: string) => Promise<void>;

export interface CallContext {
  readonly signal?: AbortSignal | undefined;
  readonly agentId?: string | undefined;
  readonly userId?: string | undefined;
  /** Present only when the client sent `_meta.progressToken`. */
  readonly reportProgress?: ProgressReporter | undefined;
  /**
   * Raw delegation chain from `_meta.gatezero.delegation` (unverified).
   * `undefined` = the call carried none.
   */
  readonly delegation?: unknown;
  /**
   * Taint state of the agent session making the call (IFC). One per MCP
   * session (`createGatewayServer` creates it). Calls without one share the
   * gateway's default session, which is the conservative choice.
   */
  readonly session?: SessionTaint | undefined;
}

export const DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS = 10_000;

type ToolCallParams = CallToolRequest["params"];

const MAX_FIELD = 256;
const clip = (value: string | undefined): string | undefined => (value === undefined ? undefined : value.slice(0, MAX_FIELD));

const errorMessage = (err: unknown): string => (err instanceof Error ? err.message : String(err));

/** Thrown internally when an audit write fails: always ends in a deny. */
class AuditUnavailable extends Error {}

export function deniedResult(message: string): CallToolResult {
  return { content: [{ type: "text", text: message }], isError: true };
}

export class Gateway {
  readonly #o: GatewayOptions;
  readonly #redact: (value: unknown) => unknown;
  readonly #scrub: Scrubber;
  readonly #now: () => Date;
  readonly #log: (message: string) => void;

  readonly #breaker: CircuitBreaker;
  readonly #receiptSigner: SigningKey | undefined;
  readonly #ledger: BudgetLedger | undefined;
  readonly #defaultSession = new SessionTaint();

  constructor(options: GatewayOptions) {
    this.#o = options;
    this.#breaker = options.breaker ?? new CircuitBreaker(options.loaded.policy.limits ?? {});
    this.#breaker.subscribe((event) => this.#onBreakerEvent(event));
    this.#receiptSigner = options.receiptSigner ?? options.audit.signer;
    const budget = options.loaded.policy.budget;
    this.#ledger = options.ledger ?? (budget !== undefined ? new BudgetLedger(budget) : undefined);
    this.#redact = createRedactor(options.redaction);
    this.#scrub = createResponseScrubber(options.secrets, options.redaction.detectors);
    this.#now = options.now ?? (() => new Date());
    this.#log = options.log ?? ((message) => process.stderr.write(`[gatezero] ${message}\n`));
  }

  /** Proxy tools/list, scrubbing anything secret-looking from the listing. */
  async listTools(params: ListToolsRequest["params"], signal?: AbortSignal): Promise<ListToolsResult> {
    let result: ListToolsResult;
    try {
      result = await this.#o.downstream.listTools(params, { signal });
    } catch (err: unknown) {
      throw new Error(`Downstream tools/list failed: ${this.#scrub.text(errorMessage(err)).slice(0, 1000)}`);
    }
    return this.#scrub(result) as ListToolsResult;
  }

  /** Enforce policy on one tools/call. Never throws; never forwards on error. */
  async handleToolCall(params: ToolCallParams, ctx: CallContext = {}): Promise<CallToolResult> {
    const requestId = randomUUID();
    const tool = typeof params.name === "string" ? params.name : "";
    const args: Record<string, unknown> = params.arguments ?? {};
    const session = ctx.session ?? this.#defaultSession;
    const base = {
      requestId,
      server: this.#o.serverId,
      tool: tool.slice(0, MAX_FIELD),
      agentId: clip(ctx.agentId),
      userId: clip(ctx.userId),
    };
    let redactedArgs: unknown = {};

    try {
      redactedArgs = this.#redact(args);

      // Circuit breaker / kill-switch: before anything else happens.
      const gate = this.#breaker.check(tool);
      if (!gate.allowed) {
        const retry = gate.retryAfterSeconds !== undefined ? ` Retry after ${gate.retryAfterSeconds}s.` : "";
        await this.#audit({
          ...base,
          eventType: "circuit_breaker",
          policyHash: this.#o.loaded.policyHash,
          effect: "deny",
          matchedRuleId: null,
          reason: `${gate.code}: ${gate.reason}`,
          arguments: redactedArgs,
          ...ifcFields(session),
        });
        return deniedResult(`GateZero denied this tool call (${gate.code}): ${gate.reason}.${retry} requestId: ${requestId}`);
      }

      // NOTE: from check() to recordDecision() everything is synchronous, so
      // concurrent calls cannot both slip under a limit.

      // Delegation: who is acting, and may they act on this tool at all?
      const delegation = this.#checkDelegation(tool, ctx.delegation);
      if (!delegation.ok) {
        this.#breaker.recordDecision("deny", tool);
        await this.#audit({
          ...base,
          eventType: "decision",
          policyHash: this.#o.loaded.policyHash,
          effect: "deny",
          matchedRuleId: null,
          reason: delegation.reason,
          arguments: redactedArgs,
          ...ifcFields(session),
        });
        return deniedResult(`GateZero denied this tool call: ${delegation.reason}. requestId: ${requestId}`);
      }
      const summary = delegation.summary;
      const effectiveCtx: CallContext = summary !== undefined ? { ...ctx, userId: summary.rootPrincipal } : ctx;
      const auditBase = {
        ...base,
        userId: clip(effectiveCtx.userId),
        ...(summary !== undefined ? { delegation: summary } : {}),
      };

      const evaluated = evaluatePolicy(
        this.#o.loaded,
        { server: this.#o.serverId, tool, arguments: args },
        {
          timestamp: this.#now().toISOString(),
          ...(effectiveCtx.agentId ? { agentId: effectiveCtx.agentId } : {}),
          ...(effectiveCtx.userId ? { userId: effectiveCtx.userId } : {}),
          integrity: session.integrity,
        },
      );

      // Budget: extract the cost and RESERVE it in this same synchronous section,
      // before any await, so concurrent calls can never race past a cap.
      const budgetGate = this.#budgetGate(evaluated, tool, args, delegation.mandates, requestId);
      const decision = this.#applyBudget(evaluated, budgetGate);
      this.#breaker.recordDecision(decision.effect, tool);
      const spend = budgetGate.kind === "unmetered" ? undefined : budgetGate.spend;
      const reservationId = budgetGate.kind === "reserved" ? budgetGate.reservationId : undefined;
      // IFC fields are read live: an entry always shows the session as it is when written.
      const audit: AuditFn = (eventType, reason, extra) =>
        this.#audit({
          ...auditBase,
          eventType,
          policyHash: decision.policyHash,
          effect: decision.effect,
          matchedRuleId: decision.matchedRuleId,
          reason,
          arguments: redactedArgs,
          evaluationMs: decision.evaluationMs,
          ...(spend !== undefined ? { spend } : {}),
          ...ifcFields(session),
          ...(extra ?? {}),
        });

      try {
        // Audit BEFORE acting. No audit, no action.
        await audit("decision", decision.reason);
        return await this.#enforce(decision, tool, args, redactedArgs, audit, effectiveCtx, { requestId, delegation: summary, spend, reservationId, session });
      } finally {
        // Denied, expired, cancelled or failed before execution: give the budget back.
        // (No-op if #forward already committed it.)
        if (reservationId !== undefined) this.#ledger?.release(reservationId);
      }
    } catch (err: unknown) {
      if (err instanceof AuditUnavailable) {
        this.#log(`audit write failed for request ${requestId}; call denied (fail-closed)`);
        return deniedResult(`GateZero denied this tool call: audit log unavailable (fail-closed). requestId: ${requestId}`);
      }
      this.#log(`gateway error for request ${requestId}: ${this.#scrub.text(errorMessage(err))}`);
      try {
        await this.#audit({
          ...base,
          eventType: "gateway_error",
          policyHash: this.#o.loaded.policyHash,
          effect: "deny",
          reason: `Gateway error (fail-closed): ${this.#scrub.text(errorMessage(err)).slice(0, 500)}`,
          arguments: redactedArgs,
          ...ifcFields(session),
        });
      } catch {
        // best effort
      }
      return deniedResult(`GateZero denied this tool call: internal gateway error (fail-closed). requestId: ${requestId}`);
    }
  }

  async #enforce(
    decision: PolicyDecision,
    tool: string,
    args: Record<string, unknown>,
    redactedArgs: unknown,
    audit: AuditFn,
    ctx: CallContext,
    state: CallState,
  ): Promise<CallToolResult> {
    const { requestId, spend, session } = state;
    switch (decision.effect) {
      case "deny": {
        const rule = decision.matchedRuleId ?? "default";
        return deniedResult(`GateZero denied this tool call (rule: ${rule}): ${decision.reason}. requestId: ${requestId}`);
      }

      case "allow":
        return this.#forward(tool, args, audit, ctx, { ...state, decision });

      case "require_approval": {
        const ttlSeconds = decision.approvalConfig.ttl_seconds;
        // IFC: a call released from a tainted session shows the approver where the untrusted data came from.
        const declassifying = decision.flow?.taint === "declassification";
        const request = this.#o.approvals.createRequest({
          server: this.#o.serverId,
          tool,
          arguments: args,
          redactedArguments: redactedArgs,
          ttlSeconds,
          reason: decision.reason,
          ruleId: decision.matchedRuleId,
          agentId: clip(ctx.agentId),
          userId: clip(ctx.userId),
          ...(spend !== undefined ? { spend } : {}),
          ...(declassifying ? { declassification: { taintSources: [...session.snapshot().taintSources] } } : {}),
        });
        const { approvalId } = request;
        await audit("approval_requested", `Approval requested (approvalId=${approvalId}, ttl=${ttlSeconds}s): ${decision.reason}`);
        this.#log(`approval required for ${tool} (approvalId=${approvalId}, expires in ${ttlSeconds}s)`);

        const stopProgress = this.#startApprovalProgress(ctx, approvalId, ttlSeconds);
        let outcome: Awaited<ReturnType<ApprovalStore["waitForDecision"]>>;
        try {
          outcome = await this.#o.approvals.waitForDecision(approvalId, ttlSeconds * 1000, ctx.signal);
        } finally {
          stopProgress();
        }
        switch (outcome) {
          case "denied": {
            const deniedBy = this.#o.approvals.get(approvalId)?.decision?.approverId ?? "unknown";
            await audit("approval_denied", `Approval denied by ${deniedBy} (approvalId=${approvalId})`);
            return deniedResult(
              deniedBy.startsWith("system:")
                ? `GateZero denied this tool call: ${deniedBy} (approvalId: ${approvalId}).`
                : `GateZero: a human approver denied this tool call (approvalId: ${approvalId}).`,
            );
          }
          case "expired":
            await audit("approval_expired", `Approval expired or was cancelled (approvalId=${approvalId})`);
            return deniedResult(`GateZero: approval was not granted in time (approvalId: ${approvalId}).`);
          case "approved": {
            const consumed = this.#o.approvals.consumeApproval(approvalId, { server: this.#o.serverId, tool, arguments: args });
            if (!consumed.ok) {
              await audit("gateway_error", `Approval could not be used: ${consumed.code} (approvalId=${approvalId})`);
              return deniedResult(`GateZero denied this tool call: approval invalid (${consumed.code}).`);
            }
            const approver = consumed.approval.decision?.approverId ?? "unknown";
            // The kill-switch may have been pulled while the human was deciding.
            const frozen = this.#breaker.checkFrozen();
            if (!frozen.allowed) {
              await audit("circuit_breaker", `Approved by ${approver} (approvalId=${approvalId}), but ${frozen.code}: ${frozen.reason}`);
              return deniedResult(`GateZero denied this tool call (${frozen.code}) after approval ${approvalId}: ${frozen.reason}.`);
            }
            // The chain may have expired while the human was deciding.
            if (ctx.delegation !== undefined) {
              const recheck = this.#checkDelegation(tool, ctx.delegation);
              if (!recheck.ok) {
                await audit("approval_expired", `Approved by ${approver} (approvalId=${approvalId}), but ${recheck.reason}`);
                return deniedResult(`GateZero denied this tool call: ${recheck.reason} (after approval ${approvalId}).`);
              }
            }
            const declassifiedBy = declassifying ? approver : undefined;
            await audit(
              "approval_granted",
              declassifying
                ? `Declassified by ${approver} (approvalId=${approvalId}): one-shot release of this exact call from a tainted session; the session stays untrusted`
                : `Approved by ${approver} (approvalId=${approvalId})`,
              { ...(declassifiedBy !== undefined ? { declassifiedBy } : {}) },
            );
            const decidedAt = consumed.approval.decision?.decidedAt;
            return this.#forward(tool, args, audit, ctx, {
              ...state,
              decision,
              declassifiedBy,
              approval: {
                approvalId,
                approverId: approver,
                approvedAt: new Date(decidedAt ?? this.#now().getTime()).toISOString(),
                argsHash: consumed.approval.argsHash,
              },
            });
          }
          default: {
            const unreachable: never = outcome;
            throw new Error(`Unknown approval outcome: ${String(unreachable)}`);
          }
        }
      }

      default: {
        const unreachable: never = decision;
        throw new Error(`Unknown decision effect: ${JSON.stringify(unreachable)}`);
      }
    }
  }

  /** Call downstream, scrub the outcome, audit it, attach a signed receipt (if configured), then return it. */
  async #forward(tool: string, args: Record<string, unknown>, audit: AuditFn, ctx: CallContext, receiptCtx: ReceiptContext): Promise<CallToolResult> {
    let result: CallToolResult;
    let auditReason: string;
    try {
      const raw = await this.#o.downstream.callTool(tool, args, {
        signal: ctx.signal,
        timeoutMs: this.#o.downstreamTimeoutMs ?? 60_000,
      });
      // A downstream server must never be able to supply (forge) GateZero metadata.
      result = withoutGatezeroMeta(this.#scrub(raw) as CallToolResult);
      auditReason = result.isError === true ? "Downstream returned an error result" : "Downstream call completed";
    } catch (err: unknown) {
      const message = this.#scrub.text(errorMessage(err)).slice(0, 1000);
      result = deniedResult(`Downstream tool call failed: ${message}`);
      auditReason = `Downstream call failed: ${message.slice(0, 500)}`;
    }
    // IFC: whatever an untrusted source returned (even an error text) is about to
    // enter the agent's context. Taint the session BEFORE the agent can see it.
    const flow = receiptCtx.decision.flow;
    if (flow?.untrustedSource === true) {
      receiptCtx.session.taint({
        tool: tool.slice(0, MAX_FIELD),
        server: this.#o.serverId,
        requestId: receiptCtx.requestId,
        labels: [...flow.taintLabels],
        timestamp: this.#now().toISOString(),
      });
      auditReason += `; session integrity -> untrusted (untrusted source${flow.taintLabels.length > 0 ? `: ${flow.taintLabels.join(", ")}` : ""})`;
    }
    // The downstream call was attempted: the money may have moved, so the spend counts.
    if (receiptCtx.reservationId !== undefined) this.#ledger?.commit(receiptCtx.reservationId);
    // If the outcome cannot be audited, the agent does not receive it.
    const acct = this.#accountability(tool, args, result, receiptCtx.decision.matchedRuleId);
    if (acct.plan !== undefined) auditReason += `; compensation plan sealed: ${acct.plan.tool} until ${acct.plan.expiresAt}`;
    else if (acct.planNote !== undefined) auditReason += `; no compensation plan: ${acct.planNote}`;
    const link = await audit("execution_result", auditReason, {
      ...(receiptCtx.declassifiedBy !== undefined ? { declassifiedBy: receiptCtx.declassifiedBy } : {}),
      reversibility: acct.reversibility,
      ...(acct.accountability !== undefined ? { accountability: acct.accountability } : {}),
      ...(acct.plan !== undefined
        ? { compensationPlan: { server: acct.plan.server, tool: acct.plan.tool, argumentsHash: acct.plan.argumentsHash, expiresAt: acct.plan.expiresAt } }
        : {}),
    });
    return this.#attachReceipt(result, tool, args, link, receiptCtx, acct);
  }

  /**
   * Accountability of an executed call. A plan is sealed only if its mapped
   * arguments survive redaction and credential scrubbing unchanged: the plan
   * travels in receipts, so it must never carry secrets or PII.
   */
  #accountability(tool: string, args: Record<string, unknown>, result: CallToolResult, ruleId: string): ExecutedAccountability {
    const base = accountabilityForRule(this.#o.loaded.policy, ruleId);
    const out = { reversibility: base.reversibility, accountability: base.accountability };
    if (base.compensation === undefined) return out;
    // The call has already run: nothing here may throw into the error path.
    try {
      const resolved = resolveCompensationPlan(base.compensation, { server: this.#o.serverId, args, result, now: this.#now() });
      if (!resolved.ok) return { ...out, planNote: resolved.reason };
      const plain = canonicalJson(resolved.plan.arguments);
      if (canonicalJson(this.#redact(resolved.plan.arguments)) !== plain || canonicalJson(this.#scrub(resolved.plan.arguments)) !== plain) {
        this.#log(`compensation plan for ${tool} withheld: mapped arguments contain redacted or secret data`);
        return { ...out, planNote: "withheld: mapped arguments contain redacted or secret data" };
      }
      return { ...out, plan: resolved.plan };
    } catch {
      return { ...out, planNote: "compensation plan could not be resolved" };
    }
  }

  /**
   * Sign a receipt for an executed call and attach it under
   * `_meta.gatezero.receipt`. Contains only hashes (no arguments, results or
   * credentials). Without a signer, the result is returned unchanged.
   */
  #attachReceipt(
    result: CallToolResult,
    tool: string,
    args: Record<string, unknown>,
    link: AuditLink | undefined,
    ctx: ReceiptContext,
    acct: ExecutedAccountability,
  ): CallToolResult {
    const signer = this.#receiptSigner;
    if (signer === undefined) return result;
    try {
      if (link === undefined) throw new Error("audit sink did not return the entry's seq / entryHash");
      const receipt = issueActionReceipt(
        {
          receiptId: randomUUID(),
          requestId: ctx.requestId,
          issuedAt: this.#now().toISOString(),
          server: this.#o.serverId,
          tool,
          argsHash: receiptHash(args),
          resultHash: receiptHash(resultForReceipt(result)),
          isError: result.isError === true,
          policyHash: ctx.decision.policyHash,
          matchedRuleId: ctx.decision.matchedRuleId,
          effect: ctx.decision.effect,
          ...(ctx.approval !== undefined ? { approval: ctx.approval } : {}),
          ...(ctx.delegation !== undefined
            ? {
                delegation: {
                  rootPrincipal: ctx.delegation.rootPrincipal,
                  subject: ctx.delegation.chainPath[ctx.delegation.chainPath.length - 1] ?? ctx.delegation.rootPrincipal,
                  depth: ctx.delegation.depth,
                  chainPath: [...ctx.delegation.chainPath],
                },
              }
            : {}),
          ...(ctx.spend !== undefined ? { spend: { amountMinor: ctx.spend.amountMinor, currency: ctx.spend.currency } } : {}),
          // Integrity of the session as the agent holds this result (after this call's own output).
          ...ifcFields(ctx.session),
          ...(ctx.declassifiedBy !== undefined ? { declassifiedBy: ctx.declassifiedBy } : {}),
          reversibility: acct.reversibility,
          ...(acct.accountability !== undefined ? { accountability: acct.accountability } : {}),
          ...(acct.plan !== undefined ? { compensationPlan: acct.plan } : {}),
          auditSeq: link.seq,
          auditEntryHash: link.entryHash,
        },
        signer,
      );
      return { ...result, _meta: { ...(result._meta ?? {}), gatezero: { receipt } } };
    } catch (err: unknown) {
      // The call already ran and is audited; return its result without a receipt rather than hiding it.
      this.#log(`could not issue an action receipt for request ${ctx.requestId}: ${this.#scrub.text(errorMessage(err)).slice(0, 300)}`);
      return result;
    }
  }

  /** The budget ledger, if the policy (or the caller) configured one. */
  get ledger(): BudgetLedger | undefined {
    return this.#ledger;
  }

  /**
   * Cost extraction + reservation. Synchronous by design. Only calls the
   * policy would let through (allow / require_approval) are metered; a
   * metered call whose cost cannot be determined exactly is denied.
   */
  #budgetGate(decision: PolicyDecision, tool: string, args: Record<string, unknown>, mandates: readonly MandateLimit[], requestId: string): BudgetGate {
    const ledger = this.#ledger;
    if (ledger === undefined || decision.effect === "deny") return { kind: "unmetered" };
    const cost = ledger.extractCost(tool, args);
    if (!cost.metered) return { kind: "unmetered" };
    if ("error" in cost) return { kind: "denied", reason: `Budget: cost cannot be determined (fail-closed): ${cost.error}` };
    const spend: Spend = { amountMinor: cost.amountMinor, currency: ledger.currency };
    const reserved = ledger.reserve({ requestId, tool, amountMinor: cost.amountMinor, mandates });
    if (!reserved.ok) return { kind: "denied", reason: `Budget denied (${reserved.code}): ${reserved.reason}`, spend };
    return { kind: "reserved", reservationId: reserved.reservationId, spend, escalate: reserved.requiresApproval };
  }

  /** Apply the budget outcome to the policy decision: deny, or escalate allow -> require_approval. */
  #applyBudget(decision: PolicyDecision, gate: BudgetGate): PolicyDecision {
    if (gate.kind === "denied") {
      return { effect: "deny", matchedRuleId: decision.matchedRuleId, reason: gate.reason, policyHash: decision.policyHash, evaluationMs: decision.evaluationMs };
    }
    if (gate.kind === "reserved" && gate.escalate && decision.effect === "allow") {
      const threshold = this.#ledger?.status().approvalThresholdMinor ?? 0;
      return {
        effect: "require_approval",
        matchedRuleId: decision.matchedRuleId,
        reason: `${decision.reason} Escalated: spend ${formatMinor(gate.spend.amountMinor, gate.spend.currency)} exceeds the approval threshold of ${formatMinor(threshold, gate.spend.currency)}.`,
        policyHash: decision.policyHash,
        evaluationMs: decision.evaluationMs,
        approvalConfig: { ttl_seconds: this.#ledger?.approvalTtlSeconds ?? 300, single_use: true },
        ...(decision.flow !== undefined ? { flow: decision.flow } : {}),
      };
    }
    return decision;
  }

  /** The breaker used by this gateway (shared with the kill-switch API). */
  get breaker(): CircuitBreaker {
    return this.#breaker;
  }

  /**
   * Audit breaker trips/resets, and on a trip deny every pending approval
   * (frozen means frozen). Deferred by a microtask so the decision that
   * caused an automatic trip is logged first.
   */
  #onBreakerEvent(event: BreakerEvent): void {
    queueMicrotask(() => {
      if (event.type === "tripped") {
        for (const pending of this.#o.approvals.listPending()) {
          this.#o.approvals.decide(pending.approvalId, {
            decision: "deny",
            approverId: "system:kill-switch",
            comment: `Breaker tripped: ${event.reason}`.slice(0, 1000),
          });
        }
      }
      const kind = event.manual ? "Kill-switch" : "Circuit breaker";
      this.#audit({
        eventType: "circuit_breaker",
        requestId: randomUUID(),
        server: this.#o.serverId,
        tool: "",
        policyHash: this.#o.loaded.policyHash,
        ...(event.type === "tripped" ? { effect: "deny" as const } : {}),
        matchedRuleId: null,
        reason: `${kind} ${event.type} by ${event.actor}: ${event.reason}`.slice(0, 2000),
        arguments: {},
      }).catch(() => this.#log(`could not audit breaker event (${event.type})`));
    });
  }

  /** Verify the call's delegation chain if present or required. Never throws. */
  #checkDelegation(tool: string, chain: unknown): DelegationCheck {
    const servers = this.#o.loaded.policy.servers;
    const required = Object.hasOwn(servers, this.#o.serverId) && servers[this.#o.serverId]?.require_delegation === true;
    if (chain === undefined) {
      return required
        ? { ok: false, reason: `Delegation required: server "${this.#o.serverId}" only accepts calls with a delegation chain (fail-closed)` }
        : { ok: true, summary: undefined, mandates: [] };
    }
    const keys = this.#o.delegation?.trustedRootKeys ?? [];
    if (keys.length === 0) return { ok: false, reason: "Delegation rejected: no trusted delegation root keys are configured (fail-closed)" };
    const result = verifyDelegationChain(chain, {
      trustedRootKeys: keys,
      server: this.#o.serverId,
      tool,
      now: this.#now(),
      ...(this.#o.delegation?.clockToleranceMs !== undefined ? { clockToleranceMs: this.#o.delegation.clockToleranceMs } : {}),
    });
    if (!result.ok) {
      return { ok: false, reason: `Delegation rejected (${result.code} at token ${result.failedIndex}): ${result.reason.slice(0, 300)}` };
    }
    return {
      ok: true,
      summary: { rootPrincipal: result.rootPrincipal, depth: result.depth, chainPath: [...result.chainPath] },
      mandates: result.mandates.map((m) => ({ key: m.tokenId, currency: m.currency, maxPerCallMinor: m.maxPerCallMinor, maxTotalMinor: m.maxTotalMinor })),
    };
  }

  /**
   * While waiting for a human, periodically tell the client we are alive.
   * Returns a stop function; the interval never outlives the wait.
   * The message carries only the approvalId and remaining time (no arguments).
   */
  #startApprovalProgress(ctx: CallContext, approvalId: string, ttlSeconds: number): () => void {
    const report = ctx.reportProgress;
    if (report === undefined) return () => undefined;

    const intervalMs = Math.max(1, this.#o.approvalProgressIntervalMs ?? DEFAULT_APPROVAL_PROGRESS_INTERVAL_MS);
    const startedAt = Date.now();
    let progress = 0;
    let stopped = false;
    const send = (): void => {
      if (stopped) return;
      progress += 1;
      const remaining = Math.max(0, Math.ceil(ttlSeconds - (Date.now() - startedAt) / 1000));
      // Notification failures (e.g. client gone) must never affect the decision.
      report(progress, `Waiting for human approval (approvalId: ${approvalId}, expires in ${remaining}s)`).catch(() => undefined);
    };
    send();
    const timer = setInterval(send, intervalMs);
    return () => {
      stopped = true;
      clearInterval(timer);
    };
  }

  async #audit(event: AuditEvent): Promise<AuditLink | undefined> {
    let written: unknown;
    try {
      written = await this.#o.audit.log(event);
    } catch (err: unknown) {
      throw new AuditUnavailable(errorMessage(err));
    }
    if (typeof written !== "object" || written === null) return undefined;
    const { seq, entryHash } = written as { seq?: unknown; entryHash?: unknown };
    return typeof seq === "number" && typeof entryHash === "string" ? { seq, entryHash } : undefined;
  }
}

/** IFC fields for an audit entry: the session's integrity, plus provenance once it is tainted. */
function ifcFields(session: SessionTaint): Pick<AuditEvent, "integrity" | "taintSources"> {
  const snap = session.snapshot();
  return snap.integrity === "untrusted" ? { integrity: snap.integrity, taintSources: [...snap.taintSources] } : { integrity: snap.integrity };
}

/** Remove any `_meta.gatezero` a downstream server put in its result (only GateZero may set it). */
function withoutGatezeroMeta(result: CallToolResult): CallToolResult {
  const meta = result._meta;
  if (meta === undefined || !Object.hasOwn(meta, "gatezero")) return result;
  const { gatezero: _dropped, ...rest } = meta;
  const { _meta: _old, ...body } = result;
  return Object.keys(rest).length > 0 ? { ...body, _meta: rest } : body;
}

/**
 * Read `_meta.gatezero.delegation` without trusting its shape. Anything
 * present under that key (even malformed) counts as "a chain was supplied"
 * and is then verified, so garbage is denied rather than ignored.
 */
export function delegationFromMeta(meta: unknown): { readonly present: boolean; readonly chain: unknown } {
  if (typeof meta !== "object" || meta === null || !Object.hasOwn(meta, "gatezero")) return { present: false, chain: undefined };
  const gz: unknown = (meta as Record<string, unknown>).gatezero;
  if (typeof gz !== "object" || gz === null) return { present: true, chain: gz };
  if (!Object.hasOwn(gz, "delegation")) return { present: false, chain: undefined };
  return { present: true, chain: (gz as Record<string, unknown>).delegation };
}

/** Wrap a Gateway in an MCP server exposing only `tools` (list + call). */
export function createGatewayServer(gateway: Gateway, info = { name: "gatezero", version: VERSION }): Server {
  const server = new Server(info, { capabilities: { tools: {} } });
  // One taint state per MCP session: it starts trusted and never becomes trusted again.
  const session = new SessionTaint();
  server.setRequestHandler(ListToolsRequestSchema, (request, extra) => gateway.listTools(request.params, extra.signal));
  server.setRequestHandler(CallToolRequestSchema, (request, extra) => {
    const progressToken = request.params._meta?.progressToken;
    const delegation = delegationFromMeta(request.params._meta);
    const reportProgress: ProgressReporter | undefined =
      progressToken === undefined
        ? undefined
        : (progress, message) =>
            extra.sendNotification({ method: "notifications/progress", params: { progressToken, progress, message } });
    return gateway.handleToolCall(request.params, {
      signal: extra.signal,
      agentId: server.getClientVersion()?.name,
      reportProgress,
      session,
      ...(delegation.present ? { delegation: delegation.chain } : {}),
    });
  });
  return server;
}
