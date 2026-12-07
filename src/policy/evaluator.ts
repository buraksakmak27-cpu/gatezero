/**
 * Pure, deterministic policy evaluator.
 *
 * `decide()` is a pure function of (policy, request, context): no I/O, no
 * clock, no randomness, no LLM. `evaluatePolicy()` wraps it with fail-closed
 * error handling and measures `evaluationMs` (metadata only; it never
 * influences the decision).
 *
 * Precedence: deny > require_approval > allow > default deny.
 */
import { globMatch } from "./glob.js";
import type { LoadedPolicy } from "./loader.js";
import { FORBIDDEN_KEYS, type ApprovalConfig, type Condition, type Rule, type Scalar } from "./schema.js";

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
}

interface DecisionBase {
  readonly reason: string;
  readonly policyHash: string;
  readonly evaluationMs: number;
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
  | { readonly effect: "allow"; readonly matchedRuleId: string; readonly reason: string }
  | {
      readonly effect: "require_approval";
      readonly matchedRuleId: string;
      readonly reason: string;
      readonly approvalConfig: ApprovalConfig;
    }
  | { readonly effect: "deny"; readonly matchedRuleId: string | null; readonly reason: string };

export const REASON_DEFAULT_DENY = "No matching rule (default deny)";
export const REASON_EVALUATION_ERROR = "Policy evaluation error (fail-closed)";
export const REASON_INVALID_REQUEST = "Invalid request (fail-closed)";
export const REASON_INVALID_CONTEXT = "Invalid evaluation context (fail-closed)";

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
  const { timestamp, agentId, userId } = context;
  if (typeof timestamp !== "string" || Number.isNaN(Date.parse(timestamp))) return false;
  if (agentId !== undefined && typeof agentId !== "string") return false;
  if (userId !== undefined && typeof userId !== "string") return false;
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
    !(r["conditions"] === undefined || Array.isArray(r["conditions"]))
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

  for (const rule of loaded.policy.rules) {
    if (!ruleMatches(rule, request)) continue;
    switch (rule.effect) {
      case "deny":
        // A matching deny always wins; nothing later can override it.
        return { effect: "deny", matchedRuleId: rule.id, reason: rule.reason };
      case "require_approval":
        approvalMatch ??= rule;
        break;
      case "allow":
        allowMatch ??= rule;
        break;
      default: {
        const unreachable: never = rule;
        throw new Error(`Unknown rule effect: ${JSON.stringify(unreachable)}`);
      }
    }
  }

  if (approvalMatch !== undefined) {
    return {
      effect: "require_approval",
      matchedRuleId: approvalMatch.id,
      reason: approvalMatch.reason,
      approvalConfig: approvalMatch.approval,
    };
  }
  if (allowMatch !== undefined) {
    return { effect: "allow", matchedRuleId: allowMatch.id, reason: allowMatch.reason };
  }
  return { effect: "deny", matchedRuleId: null, reason: REASON_DEFAULT_DENY };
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
