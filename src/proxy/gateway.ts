/**
 * GateZero MCP gateway: the `tools/call` enforcement pipeline.
 *
 *   requestId -> redact args -> evaluatePolicy -> audit "decision" (or DENY)
 *     deny             -> isError result, downstream never called
 *     allow            -> downstream -> scrub -> audit "execution_result"
 *     require_approval -> approval request -> audit "approval_requested"
 *                         -> wait -> denied/expired: isError
 *                                 -> approved: consume (bound to tool+args+TTL)
 *                                    -> audit "approval_granted" -> downstream
 *                                    -> scrub -> audit "execution_result"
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
import { evaluatePolicy, type PolicyDecision } from "../policy/evaluator.js";
import type { LoadedPolicy } from "../policy/loader.js";
import type { DownstreamTools } from "./downstream.js";
import { createResponseScrubber, type Scrubber } from "./scrub.js";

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
}

export interface CallContext {
  readonly signal?: AbortSignal | undefined;
  readonly agentId?: string | undefined;
  readonly userId?: string | undefined;
}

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

  constructor(options: GatewayOptions) {
    this.#o = options;
    this.#redact = createRedactor(options.redaction);
    this.#scrub = createResponseScrubber(options.secrets, options.redaction.detectors);
    this.#now = options.now ?? (() => new Date());
    this.#log = options.log ?? ((message) => process.stderr.write(`[gatezero] ${message}\n`));
  }

  /** Proxy tools/list, scrubbing anything secret-looking from the listing. */
  async listTools(params: ListToolsRequest["params"], signal?: AbortSignal): Promise<ListToolsResult> {
    const result = await this.#o.downstream.listTools(params, { signal });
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
      const decision = evaluatePolicy(
        this.#o.loaded,
        { server: this.#o.serverId, tool, arguments: args },
        { timestamp: this.#now().toISOString(), ...(ctx.agentId ? { agentId: ctx.agentId } : {}), ...(ctx.userId ? { userId: ctx.userId } : {}) },
      );
      const audit = (eventType: AuditEvent["eventType"], reason: string): Promise<void> =>
        this.#audit({
          ...base,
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
      return await this.#enforce(decision, tool, args, redactedArgs, audit, ctx, requestId);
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

        const outcome = await this.#o.approvals.waitForDecision(approvalId, ttlSeconds * 1000, ctx.signal);
        switch (outcome) {
          case "denied":
            await audit("approval_denied", `Approval denied by a human approver (approvalId=${approvalId})`);
            return deniedResult(`GateZero: a human approver denied this tool call (approvalId: ${approvalId}).`);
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

  async #audit(event: AuditEvent): Promise<void> {
    try {
      await this.#o.audit.log(event);
    } catch (err: unknown) {
      throw new AuditUnavailable(errorMessage(err));
    }
  }
}

/** Wrap a Gateway in an MCP server exposing only `tools` (list + call). */
export function createGatewayServer(gateway: Gateway, info = { name: "gatezero", version: "0.1.0" }): Server {
  const server = new Server(info, { capabilities: { tools: {} } });
  server.setRequestHandler(ListToolsRequestSchema, (request, extra) => gateway.listTools(request.params, extra.signal));
  server.setRequestHandler(CallToolRequestSchema, (request, extra) =>
    gateway.handleToolCall(request.params, { signal: extra.signal, agentId: server.getClientVersion()?.name }),
  );
  return server;
}
