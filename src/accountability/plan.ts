/**
 * Accountability of one authorized call, and resolution of its compensation
 * plan. Pure functions: the clock is passed in.
 *
 * The rule that authorized a call (its `matchedRuleId`) defines the call's
 * accountability: owner + liability cap, reversibility, and (for compensable
 * calls) how to undo it. A compensation plan is resolved only from a
 * successful call, by copying the values named in `arg_map`:
 *   `$args.<path>`   from the original call's arguments
 *   `$result.<path>` from its result: `structuredContent`, or else a single
 *                    text content item holding a JSON object
 * Any missing value means NO plan (fail-closed: never a partial compensation).
 */
import { lookupArg } from "../policy/evaluator.js";
import { DEFAULT_COMPENSATION_WINDOW_SECONDS, type CompensationSpec, type Policy, type Rule } from "../policy/schema.js";
import { canonicalJson, sha256Hex } from "../utils/canonical.js";
import { MAX_COMPENSATION_ARGS_BYTES, type Accountability, type CompensationPlan, type Reversibility } from "./types.js";

export interface CallAccountability {
  readonly reversibility: Reversibility;
  readonly accountability?: Accountability;
  readonly compensation?: CompensationSpec;
}

type ActiveRule = Extract<Rule, { effect: "allow" | "require_approval" }>;

/** Default reversibility: declared, else read_only -> reversible, compensation -> compensable, else irreversible. */
export function inferReversibility(rule: Pick<ActiveRule, "reversibility" | "read_only" | "compensation">): Reversibility {
  if (rule.reversibility !== undefined) return rule.reversibility;
  if (rule.compensation !== undefined) return "compensable";
  if (rule.read_only === true) return "reversible";
  return "irreversible";
}

/**
 * Accountability of a call authorized by `ruleId`. An unknown or deny rule
 * yields `irreversible` with no owner: GateZero never claims an action can be
 * undone unless the policy says how.
 */
export function accountabilityForRule(policy: Policy, ruleId: string | null): CallAccountability {
  const rule = ruleId === null ? undefined : policy.rules.find((r) => r.id === ruleId);
  if (rule === undefined || rule.effect === "deny") return { reversibility: "irreversible" };
  const reversibility = inferReversibility(rule);
  const a = rule.accountability;
  return {
    reversibility,
    ...(a !== undefined
      ? {
          accountability: {
            owner: a.owner,
            ...(a.liability_cap_cents !== undefined && a.currency !== undefined ? { liabilityCapMinor: a.liability_cap_cents, currency: a.currency } : {}),
          },
        }
      : {}),
    ...(reversibility === "compensable" && rule.compensation !== undefined ? { compensation: rule.compensation } : {}),
  };
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const proto: unknown = Object.getPrototypeOf(value);
  return proto === Object.prototype || proto === null;
}

/** The object `$result.<path>` is resolved against, or undefined if the result has no structured form. */
export function structuredResult(result: unknown): Record<string, unknown> | undefined {
  if (!isPlainObject(result)) return undefined;
  if (isPlainObject(result["structuredContent"])) return result["structuredContent"];
  const content = result["content"];
  if (!Array.isArray(content) || content.length !== 1) return undefined;
  const item: unknown = content[0];
  if (!isPlainObject(item) || item["type"] !== "text" || typeof item["text"] !== "string") return undefined;
  try {
    const parsed: unknown = JSON.parse(item["text"]);
    return isPlainObject(parsed) ? parsed : undefined;
  } catch {
    return undefined;
  }
}

export type PlanResolution = { readonly ok: true; readonly plan: CompensationPlan } | { readonly ok: false; readonly reason: string };

export interface ResolvePlanInput {
  readonly server: string;
  readonly args: Readonly<Record<string, unknown>>;
  /** The result as returned to the agent (scrubbed). */
  readonly result: unknown;
  readonly now: Date;
}

/** Resolve and seal a compensation plan. Never throws. */
export function resolveCompensationPlan(spec: CompensationSpec, input: ResolvePlanInput): PlanResolution {
  try {
    if (isPlainObject(input.result) && input.result["isError"] === true) {
      return { ok: false, reason: "the call returned an error; there is nothing to compensate" };
    }
    const result = structuredResult(input.result);
    const mapped: Record<string, unknown> = {};
    for (const [name, ref] of Object.entries(spec.arg_map)) {
      const [root, ...rest] = ref.split(".");
      const source = root === "$args" ? input.args : result;
      if (source === undefined) return { ok: false, reason: `${ref}: the result has no structured content` };
      const found = lookupArg(source, rest.join("."));
      if (!found.found || found.value === undefined || found.value === null) return { ok: false, reason: `${ref} is missing` };
      mapped[name] = found.value;
    }
    const canonical = canonicalJson(mapped);
    if (Buffer.byteLength(canonical, "utf8") > MAX_COMPENSATION_ARGS_BYTES) {
      return { ok: false, reason: `mapped arguments exceed ${MAX_COMPENSATION_ARGS_BYTES} bytes` };
    }
    const nowMs = input.now.getTime();
    if (!Number.isFinite(nowMs)) return { ok: false, reason: "invalid clock" };
    const windowSeconds = spec.window_seconds ?? DEFAULT_COMPENSATION_WINDOW_SECONDS;
    return {
      ok: true,
      plan: Object.freeze({
        server: input.server,
        tool: spec.tool,
        arguments: JSON.parse(canonical) as Record<string, unknown>,
        argumentsHash: sha256Hex(canonical),
        expiresAt: new Date(nowMs + windowSeconds * 1000).toISOString(),
      }),
    };
  } catch (err: unknown) {
    return { ok: false, reason: `compensation plan could not be resolved: ${err instanceof Error ? err.message : String(err)}` };
  }
}
