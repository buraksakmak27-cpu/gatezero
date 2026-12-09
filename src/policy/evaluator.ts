/**
 * Pure, deterministic policy evaluator.
 *
 * `decide()` is a pure function of (policy, request, context): no I/O, no
 * clock, no randomness, no LLM. `evaluatePolicy()` wraps it with fail-closed
 * error handling and measures `evaluationMs` (metadata only; it never
 * influences the decision).
 *
 * Precedence: deny > require_approval > allow > default deny.
 *
 * Information Flow Control (IFC): the session's integrity ("trusted" |
 * "untrusted") arrives in the context like the timestamp. If the session is
 * untrusted and the call needs a trusted context, the matched allow /
 * require_approval is overridden: DENY (`TAINT_VIOLATION`) or, when every
 * matching rule says `on_tainted: require_approval`, a one-shot human
 * declassification. Flags are combined conservatively over ALL matching
 * rules, so rule order can never switch a check off.
 */
import { globMatch } from "./glob.js";
import type { LoadedPolicy } from "./loader.js";
import type { SessionIntegrity } from "../ifc/session.js";
import { FORBIDDEN_KEYS, type ApprovalConfig, type Condition, type OnTainted, type Policy, type Rule, type Scalar } from "./schema.js";

export interface ToolCallRequest {
  readonly server: string;
  readonly tool: string;
  readonly arguments: Readonly<Record<string, unknown>>;
}

export interface EvaluationContext {
  /** ISO-8601 time of the request, supplied by the caller (never read inside). */
  readonly timestamp: string;
  readonly agentId?: string;
  readonly userId?: string;
  /** Integrity of the calling session (IFC). Omitted = "trusted" (no untrusted data seen). */
  readonly integrity?: SessionIntegrity;
}

/** IFC classification of a call, derived from every matching allow / require_approval rule. */
export interface FlowAssessment {
  /** Running the tool taints the session. */
  readonly untrustedSource: boolean;
  /** Union of the matching rules' taint_labels (sorted, unique). */
  readonly taintLabels: readonly string[];
  /** The tool may only run in a trusted session (or after a declassification). */
  readonly requiresTrustedContext: boolean;
  readonly onTainted: OnTainted;
  /** Set when the session's taint changed the outcome. */
  readonly taint?: "violation" | "declassification";
}

interface DecisionBase {
  readonly reason: string;
  readonly policyHash: string;
  readonly evaluationMs: number;
  readonly flow?: FlowAssessment;
}

export type PolicyDecision =
  | (DecisionBase & { readonly effect: "allow"; readonly matchedRuleId: string })
  | (DecisionBase & {
      readonly effect: "require_approval";
      readonly matchedRuleId: string;
      readonly approvalConfig: ApprovalConfig;
    })
  | (DecisionBase & { readonly effect: "deny"; readonly matchedRuleId: string | null });

/** A decision before timing metadata is attached. */
export type Verdict =
  | { readonly effect: "allow"; readonly matchedRuleId: string; readonly reason: string; readonly flow?: FlowAssessment }
  | {
      readonly effect: "require_approval";
      readonly matchedRuleId: string;
      readonly reason: string;
      readonly approvalConfig: ApprovalConfig;
      readonly flow?: FlowAssessment;
    }
  | { readonly effect: "deny"; readonly matchedRuleId: string | null; readonly reason: string; readonly flow?: FlowAssessment };

export const REASON_DEFAULT_DENY = "No matching rule (default deny)";
export const REASON_EVALUATION_ERROR = "Policy evaluation error (fail-closed)";
export const REASON_INVALID_REQUEST = "Invalid request (fail-closed)";
export const REASON_INVALID_CONTEXT = "Invalid evaluation context (fail-closed)";
/** Prefix of every IFC block reason (also the code agents and operators see). */
export const TAINT_VIOLATION = "TAINT_VIOLATION";
/** TTL of a declassification approval when the matched rule has no approval block of its own. */
export const DEFAULT_DECLASSIFICATION_TTL_SECONDS = 300;

const MAX_NAME_LENGTH = 256;
const UNKNOWN_POLICY_HASH = "unknown";

// ---------------------------------------------------------------------------
// Input guards
// ---------------------------------------------------------------------------

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

function isValidName(value: unknown): value is string {
  return typeof value === "string" && value.length > 0 && value.length <= MAX_NAME_LENGTH;
}

function isValidRequest(request: unknown): request is ToolCallRequest {
  if (!isPlainObject(request)) return false;
  return isValidName(request["server"]) && isValidName(request["tool"]) && isPlainObject(request["arguments"]);
}

function isValidContext(context: unknown): context is EvaluationContext {
  if (!isPlainObject(context)) return false;
  const { timestamp, agentId, userId, integrity } = context;
  if (typeof timestamp !== "string" || Number.isNaN(Date.parse(timestamp))) return false;
  if (agentId !== undefined && typeof agentId !== "string") return false;
  if (userId !== undefined && typeof userId !== "string") return false;
  if (integrity !== undefined && integrity !== "trusted" && integrity !== "untrusted") return false;
  return true;
}

// ---------------------------------------------------------------------------
// Argument lookup & conditions
// ---------------------------------------------------------------------------

type Lookup = { readonly found: true; readonly value: unknown } | { readonly found: false };
const NOT_FOUND: Lookup = { found: false };

/**
 * Resolve a dot-path against plain objects only, using own properties only.
 * Arrays, class instances and inherited properties are never traversed, and
 * reserved keys are refused even if the schema somehow let them through.
 */
export function lookupArg(args: Readonly<Record<string, unknown>>, path: string): Lookup {
  let current: unknown = args;
  for (const segment of path.split(".")) {
    if (FORBIDDEN_KEYS.has(segment)) return NOT_FOUND;
    if (!isPlainObject(current) || !Object.hasOwn(current, segment)) return NOT_FOUND;
    current = current[segment];
  }
  return { found: true, value: current };
}

function isScalar(value: unknown): value is Scalar {
  return typeof value === "string" || typeof value === "boolean" || (typeof value === "number" && Number.isFinite(value));
}

/**
 * Evaluate one condition. Missing paths and type mismatches evaluate to
 * `false` (never coerced). Negative operators (`not_equals`, `not_in`) also
 * require the value to be a scalar of a type present in the condition, so
 * that e.g. an array or object never "differs" its way into a match.
 */
export function evaluateCondition(condition: Condition, args: Readonly<Record<string, unknown>>): boolean {
  const lookup = lookupArg(args, condition.arg);
  if (!lookup.found) return false;
  const actual = lookup.value;

  switch (condition.op) {
    case "equals":
      return isScalar(actual) && actual === condition.value;
    case "not_equals":
      return isScalar(actual) && typeof actual === typeof condition.value && actual !== condition.value;
    case "in":
      return isScalar(actual) && condition.value.includes(actual);
    case "not_in":
      return (
        isScalar(actual) &&
        condition.value.some((v) => typeof v === typeof actual) &&
        !condition.value.includes(actual)
      );
    case "starts_with":
      return typeof actual === "string" && actual.startsWith(condition.value);
    case "ends_with":
      return typeof actual === "string" && actual.endsWith(condition.value);
    case "glob":
      // globMatch throws on oversized input; evaluatePolicy turns that into deny.
      return typeof actual === "string" && globMatch(condition.value, actual);
    case "gt":
      return typeof actual === "number" && Number.isFinite(actual) && actual > condition.value;
    case "gte":
      return typeof actual === "number" && Number.isFinite(actual) && actual >= condition.value;
    case "lt":
      return typeof actual === "number" && Number.isFinite(actual) && actual < condition.value;
    case "lte":
      return typeof actual === "number" && Number.isFinite(actual) && actual <= condition.value;
    default: {
      const unreachable: never = condition;
      throw new Error(`Unknown condition operator: ${JSON.stringify(unreachable)}`);
    }
  }
}

const RULE_EFFECTS: ReadonlySet<unknown> = new Set(["deny", "require_approval", "allow"]);

/**
 * Cheap structural check so a corrupted rule (e.g. a damaged deny rule) can
 * never be silently skipped: it throws, and evaluatePolicy turns that into deny.
 */
function assertRuleShape(rule: Rule): void {
  const r: unknown = rule;
  if (
    !isPlainObject(r) ||
    !RULE_EFFECTS.has(r["effect"]) ||
    typeof r["id"] !== "string" ||
    typeof r["server"] !== "string" ||
    !Array.isArray(r["tools"]) ||
    !(r["conditions"] === undefined || Array.isArray(r["conditions"])) ||
    !(r["taint_labels"] === undefined || Array.isArray(r["taint_labels"]))
  ) {
    throw new Error("Corrupted policy rule");
  }
}

export function ruleMatches(rule: Rule, request: ToolCallRequest): boolean {
  assertRuleShape(rule);
  if (rule.server !== request.server) return false;
  if (!rule.tools.some((pattern) => globMatch(pattern, request.tool))) return false;
  const conditions = rule.conditions ?? [];
  return conditions.every((condition) => evaluateCondition(condition, request.arguments));
}

// ---------------------------------------------------------------------------
// Decision
// ---------------------------------------------------------------------------

/**
 * Pure decision function. May throw on corrupted input; callers that need the
 * fail-closed guarantee must use `evaluatePolicy`.
 */
export function decide(loaded: LoadedPolicy, request: unknown, context: unknown): Verdict {
  if (!isValidRequest(request)) return { effect: "deny", matchedRuleId: null, reason: REASON_INVALID_REQUEST };
  if (!isValidContext(context)) return { effect: "deny", matchedRuleId: null, reason: REASON_INVALID_CONTEXT };

  let approvalMatch: Extract<Rule, { effect: "require_approval" }> | undefined;
  let allowMatch: Extract<Rule, { effect: "allow" }> | undefined;
  const matched: FlowRule[] = [];

  for (const rule of loaded.policy.rules) {
    if (!ruleMatches(rule, request)) continue;
    switch (rule.effect) {
      case "deny":
        // A matching deny always wins; nothing later can override it.
        return { effect: "deny", matchedRuleId: rule.id, reason: rule.reason };
      case "require_approval":
        approvalMatch ??= rule;
        matched.push(rule);
        break;
      case "allow":
        allowMatch ??= rule;
        matched.push(rule);
        break;
      default: {
        const unreachable: never = rule;
        throw new Error(`Unknown rule effect: ${JSON.stringify(unreachable)}`);
      }
    }
  }

  const winner = approvalMatch ?? allowMatch;
  if (winner === undefined) return { effect: "deny", matchedRuleId: null, reason: REASON_DEFAULT_DENY };

  const flow = assessFlow(loaded.policy, matched);
  if (context.integrity === "untrusted" && flow.requiresTrustedContext) {
    const why = `${TAINT_VIOLATION}: "${request.tool}" requires a trusted context, but this session has ingested untrusted data`;
    switch (flow.onTainted) {
      case "deny":
        return { effect: "deny", matchedRuleId: winner.id, reason: `${why} (rule "${winner.id}" would otherwise apply; fail-closed)`, flow: { ...flow, taint: "violation" } };
      case "require_approval":
        return {
          effect: "require_approval",
          matchedRuleId: winner.id,
          reason: `${why}. One-shot human declassification required (rule "${winner.id}": ${winner.reason})`,
          approvalConfig: approvalMatch?.approval ?? { ttl_seconds: DEFAULT_DECLASSIFICATION_TTL_SECONDS, single_use: true },
          flow: { ...flow, taint: "declassification" },
        };
      default: {
        const unreachable: never = flow.onTainted;
        throw new Error(`Unknown on_tainted: ${String(unreachable)}`);
      }
    }
  }

  if (approvalMatch !== undefined) {
    return { effect: "require_approval", matchedRuleId: approvalMatch.id, reason: approvalMatch.reason, approvalConfig: approvalMatch.approval, flow };
  }
  return { effect: "allow", matchedRuleId: winner.id, reason: winner.reason, flow };
}

type FlowRule = Extract<Rule, { effect: "allow" | "require_approval" }>;

/**
 * Combine the IFC flags of every matching allow / require_approval rule,
 * always in the restrictive direction:
 * - untrusted source if ANY matching rule says so (labels are united);
 * - needs a trusted context if ANY rule requires it, or (isolation mode) if
 *   NOT EVERY matching rule is read_only;
 * - on_tainted is "require_approval" only if EVERY matching rule (falling back
 *   to the policy default, itself defaulting to "deny") says so.
 */
export function assessFlow(policy: Policy, matched: readonly FlowRule[]): FlowAssessment {
  const isolated = policy.isolate_untrusted_flow === true;
  const fallback: OnTainted = policy.on_tainted ?? "deny";
  const labels = new Set<string>();
  let untrustedSource = false;
  let requiresTrustedContext = false;
  let allReadOnly = matched.length > 0;
  let onTainted: OnTainted = "require_approval";
  for (const rule of matched) {
    if (rule.untrusted_source === true) {
      untrustedSource = true;
      for (const label of rule.taint_labels ?? []) labels.add(label);
    }
    if (rule.requires_trusted_context === true) requiresTrustedContext = true;
    if (rule.read_only !== true) allReadOnly = false;
    if ((rule.on_tainted ?? fallback) === "deny") onTainted = "deny";
  }
  if (isolated && !allReadOnly) requiresTrustedContext = true;
  if (matched.length === 0) onTainted = "deny";
  return { untrustedSource, taintLabels: [...labels].sort(), requiresTrustedContext, onTainted };
}

function readPolicyHash(loaded: unknown): string {
  try {
    if (typeof loaded === "object" && loaded !== null) {
      const hash: unknown = (loaded as { policyHash?: unknown }).policyHash;
      if (typeof hash === "string") return hash;
    }
  } catch {
    // fall through
  }
  return UNKNOWN_POLICY_HASH;
}

/**
 * Evaluate a tool call against a loaded policy. Never throws: any unexpected
 * error (corrupted policy, hostile argument objects, limits exceeded) yields
 * a deny decision.
 */
export function evaluatePolicy(loaded: LoadedPolicy, request: ToolCallRequest, context: EvaluationContext): PolicyDecision {
  const start = performance.now();
  let verdict: Verdict;
  try {
    verdict = decide(loaded, request, context);
  } catch {
    verdict = { effect: "deny", matchedRuleId: null, reason: REASON_EVALUATION_ERROR };
  }
  const evaluationMs = performance.now() - start;
  const policyHash = readPolicyHash(loaded);
  return Object.freeze({ ...verdict, policyHash, evaluationMs });
}
