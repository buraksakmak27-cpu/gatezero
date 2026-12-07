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
import type { PublicVerificationKey } from "../audit/signing.js";
import { verifyDelegationChain } from "../delegation/verifier.js";
import { CircuitBreaker, type BreakerEvent } from "../limits/breaker.js";
import { evaluatePolicy, type PolicyDecision } from "../policy/evaluator.js";
import type { LoadedPolicy } from "../policy/loader.js";
import type { DownstreamTools } from "./downstream.js";
import { createResponseScrubber, type Scrubber } from "./scrub.js";
import { VERSION } from "../version.js";

/** The subset of AuditLogger the gateway needs (eases testing). */
export interface AuditSink {
  log(event: AuditEvent): Promise<unknown>;
}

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
}

export interface DelegationOptions {
  readonly trustedRootKeys: readonly PublicVerificationKey[];
  /** Tolerated clock skew for token `issuedAt` (default 0). */
  readonly clockToleranceMs?: number;
}

/** Verified delegation summary recorded in audit entries. */
type DelegationSummary = NonNullable<AuditEvent["delegation"]>;

type DelegationCheck =
  | { readonly ok: true; readonly summary: DelegationSummary | undefined }
  | { readonly ok: false; readonly reason: string };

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

  constructor(options: GatewayOptions) {
    this.#o = options;
    this.#breaker = options.breaker ?? new CircuitBreaker(options.loaded.policy.limits ?? {});
    this.#breaker.subscribe((event) => this.#onBreakerEvent(event));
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

      const decision = evaluatePolicy(
        this.#o.loaded,
        { server: this.#o.serverId, tool, arguments: args },
        {
          timestamp: this.#now().toISOString(),
          ...(effectiveCtx.agentId ? { agentId: effectiveCtx.agentId } : {}),
          ...(effectiveCtx.userId ? { userId: effectiveCtx.userId } : {}),
        },
      );
      this.#breaker.recordDecision(decision.effect, tool);
      const audit = (eventType: AuditEvent["eventType"], reason: string): Promise<void> =>
        this.#audit({
          ...auditBase,
          eventType,
          policyHash: decision.policyHash,
          effect: decision.effect,
          matchedRuleId: decision.matchedRuleId,
          reason,
          arguments: redactedArgs,
          evaluationMs: decision.evaluationMs,
        });

      // Audit BEFORE acting. No audit, no action.
      await audit("decision", decision.reason);
      return await this.#enforce(decision, tool, args, redactedArgs, audit, effectiveCtx, requestId);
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
    audit: (eventType: AuditEvent["eventType"], reason: string) => Promise<void>,
    ctx: CallContext,
    requestId: string,
  ): Promise<CallToolResult> {
    switch (decision.effect) {
      case "deny": {
        const rule = decision.matchedRuleId ?? "default";
        return deniedResult(`GateZero denied this tool call (rule: ${rule}): ${decision.reason}. requestId: ${requestId}`);
      }

      case "allow":
        return this.#forward(tool, args, audit, ctx);

      case "require_approval": {
        const ttlSeconds = decision.approvalConfig.ttl_seconds;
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
            await audit("approval_granted", `Approved by ${approver} (approvalId=${approvalId})`);
            return this.#forward(tool, args, audit, ctx);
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

  /** Call downstream, scrub the outcome, audit it, then return it. */
  async #forward(
    tool: string,
    args: Record<string, unknown>,
    audit: (eventType: AuditEvent["eventType"], reason: string) => Promise<void>,
    ctx: CallContext,
  ): Promise<CallToolResult> {
    let result: CallToolResult;
    let auditReason: string;
    try {
      const raw = await this.#o.downstream.callTool(tool, args, {
        signal: ctx.signal,
        timeoutMs: this.#o.downstreamTimeoutMs ?? 60_000,
      });
      result = this.#scrub(raw) as CallToolResult;
      auditReason = result.isError === true ? "Downstream returned an error result" : "Downstream call completed";
    } catch (err: unknown) {
      const message = this.#scrub.text(errorMessage(err)).slice(0, 1000);
      result = deniedResult(`Downstream tool call failed: ${message}`);
      auditReason = `Downstream call failed: ${message.slice(0, 500)}`;
    }
    // If the outcome cannot be audited, the agent does not receive it.
    await audit("execution_result", auditReason);
    return result;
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
        : { ok: true, summary: undefined };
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
    return { ok: true, summary: { rootPrincipal: result.rootPrincipal, depth: result.depth, chainPath: [...result.chainPath] } };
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

  async #audit(event: AuditEvent): Promise<void> {
    try {
      await this.#o.audit.log(event);
    } catch (err: unknown) {
      throw new AuditUnavailable(errorMessage(err));
    }
  }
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
      ...(delegation.present ? { delegation: delegation.chain } : {}),
    });
  });
  return server;
}
