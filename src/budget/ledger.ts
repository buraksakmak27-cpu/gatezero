/**
 * Hard budget envelope: deterministic, integer-only spend ledger.
 *
 * Invariants:
 * - Money is an integer number of MINOR units (e.g. cents). No floating-point
 *   arithmetic anywhere: amounts are validated with Number.isSafeInteger and
 *   decimal input is parsed as text.
 * - Fail-closed cost extraction: a metered tool whose cost cannot be
 *   determined exactly is an error (the gateway denies it).
 * - Two-phase, synchronous reservation: `reserve()` checks AND holds the
 *   amount in one synchronous step, so concurrent calls can never race past a
 *   cap. A reservation is later either `commit()`ed (the call ran) or
 *   `release()`d (denied / expired / failed before execution). Both are
 *   idempotent.
 * - Time only comes from the injected clock; no I/O.
 *
 * Limits checked by `reserve()`: the policy's per-call ceiling, the policy's
 * sliding-window total (committed + currently reserved + amount), and every
 * spend mandate carried by the call's delegation chain (per-call and
 * lifetime totals, tracked per delegation token across all its descendants).
 */
import { randomUUID } from "node:crypto";
import { globMatch } from "../policy/glob.js";
import { lookupArg } from "../policy/evaluator.js";
import type { Budget, CostExtractor } from "../policy/schema.js";

export type CostExtraction =
  | { readonly metered: false }
  | { readonly metered: true; readonly amountMinor: number }
  | { readonly metered: true; readonly error: string };

/** A spend cap from one delegation token (the key is the token id). */
export interface MandateLimit {
  readonly key: string;
  readonly currency: string;
  readonly maxPerCallMinor: number;
  readonly maxTotalMinor: number;
}

export interface ReserveInput {
  readonly requestId: string;
  readonly tool: string;
  readonly amountMinor: number;
  /** Spend mandates of the delegation chain (root to leaf); all of them must hold. */
  readonly mandates?: readonly MandateLimit[];
}

export type ReserveFailureCode = "EXCEEDS_PER_CALL_CAP" | "BUDGET_EXHAUSTED" | "MANDATE_EXCEEDED" | "CURRENCY_MISMATCH" | "INVALID_AMOUNT";

export type ReserveResult =
  | { readonly ok: true; readonly reservationId: string; readonly requiresApproval: boolean; readonly remainingMinor: number }
  | { readonly ok: false; readonly code: ReserveFailureCode; readonly reason: string };

export interface BudgetStatus {
  readonly currency: string;
  readonly windowLimitMinor: number;
  readonly windowSeconds: number;
  /** Committed spend inside the current window. */
  readonly spentMinor: number;
  /** Held by reservations (pending approvals / in-flight calls). */
  readonly reservedMinor: number;
  readonly remainingMinor: number;
  readonly maxPerCallMinor: number;
  readonly approvalThresholdMinor: number | null;
}

const MINOR_TEXT = /^(0|[1-9]\d*)$/;
/** Up to 2 fraction digits, no sign, no exponent, no whitespace, no leading zeros. */
const MAJOR_TEXT = /^(0|[1-9]\d*)(?:\.(\d{1,2}))?$/;
const MAX = BigInt(Number.MAX_SAFE_INTEGER);

const isAmount = (n: number): boolean => Number.isSafeInteger(n) && n >= 0;

/** Parse an integer minor-unit amount (safe integer number, or a canonical digit string). */
export function parseMinorAmount(value: unknown): { ok: true; amountMinor: number } | { ok: false; error: string } {
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return { ok: false, error: "amount is not a finite number" };
    if (value < 0) return { ok: false, error: "amount is negative" };
    if (!Number.isInteger(value)) return { ok: false, error: "minor-unit amount must be an integer" };
    if (!Number.isSafeInteger(value)) return { ok: false, error: "amount exceeds the safe integer range" };
    return { ok: true, amountMinor: value };
  }
  if (typeof value === "string") {
    if (!MINOR_TEXT.test(value)) return { ok: false, error: "minor-unit amount must be a non-negative integer" };
    const big = BigInt(value);
    if (big > MAX) return { ok: false, error: "amount exceeds the safe integer range" };
    return { ok: true, amountMinor: Number(big) };
  }
  return { ok: false, error: `amount has the wrong type (${value === null ? "null" : typeof value})` };
}

/**
 * Parse a major-unit decimal (e.g. "12.50" or 12.5) into exact minor units
 * (1250). Numbers are converted with String() (shortest round-trip form) and
 * then parsed as text, so 0.1 + 0.2-style drift can never creep in:
 * anything that is not exactly representable with 2 decimals is rejected.
 */
export function parseMajorAmount(value: unknown): { ok: true; amountMinor: number } | { ok: false; error: string } {
  let text: string;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) return { ok: false, error: "amount is not a finite number" };
    if (value < 0 || Object.is(value, -0)) return { ok: false, error: "amount is negative" };
    text = String(value);
  } else if (typeof value === "string") {
    text = value;
  } else {
    return { ok: false, error: `amount has the wrong type (${value === null ? "null" : typeof value})` };
  }
  if (text.startsWith("-")) return { ok: false, error: "amount is negative" };
  const match = MAJOR_TEXT.exec(text);
  if (match === null) return { ok: false, error: "amount must be a plain decimal with at most 2 decimal places" };
  const whole = BigInt(match[1] ?? "0");
  const fraction = BigInt((match[2] ?? "").padEnd(2, "0"));
  const minor = whole * 100n + fraction;
  if (minor > MAX) return { ok: false, error: "amount exceeds the safe integer range" };
  return { ok: true, amountMinor: Number(minor) };
}

function toolMatches(patterns: readonly string[], tool: string): boolean {
  try {
    return patterns.some((p) => globMatch(p, tool));
  } catch {
    return true; // over-long tool name: treat as metered (fail-closed)
  }
}

/** Deterministic cost of a call. The first extractor whose tools match decides. */
export function extractCost(tool: string, args: Readonly<Record<string, unknown>>, extractors: readonly CostExtractor[]): CostExtraction {
  const extractor = extractors.find((e) => toolMatches(e.tools, tool));
  if (extractor === undefined) return { metered: false };
  if ("fixed_cost_minor" in extractor) {
    return isAmount(extractor.fixed_cost_minor)
      ? { metered: true, amountMinor: extractor.fixed_cost_minor }
      : { metered: true, error: "invalid fixed_cost_minor" };
  }
  const found = lookupArg(args, extractor.arg);
  if (!found.found) return { metered: true, error: `cost argument "${extractor.arg}" is missing` };
  const parsed = extractor.unit === "minor" ? parseMinorAmount(found.value) : parseMajorAmount(found.value);
  return parsed.ok ? { metered: true, amountMinor: parsed.amountMinor } : { metered: true, error: `cost argument "${extractor.arg}": ${parsed.error}` };
}

interface Reservation {
  readonly amountMinor: number;
  readonly mandateKeys: readonly string[];
}

interface SpendEntry {
  readonly at: number;
  readonly amountMinor: number;
}

export interface BudgetLedgerOptions {
  /** Clock in epoch milliseconds (default Date.now). */
  readonly now?: () => number;
}

/** Format minor units for humans (2 decimals; integer arithmetic only). */
export function formatMinor(amountMinor: number, currency: string): string {
  const whole = Math.trunc(amountMinor / 100);
  const cents = amountMinor - whole * 100;
  return `${currency} ${whole}.${String(cents).padStart(2, "0")}`;
}

export class BudgetLedger {
  readonly #budget: Budget;
  readonly #now: () => number;
  readonly #windowMs: number;
  /** Committed spend, oldest first (pruned as the window slides). */
  readonly #spent: SpendEntry[] = [];
  #spentTotal = 0;
  readonly #reservations = new Map<string, Reservation>();
  #reservedTotal = 0;
  /** Lifetime committed / reserved totals per mandate (delegation token id). */
  readonly #mandateSpent = new Map<string, number>();
  readonly #mandateReserved = new Map<string, number>();

  constructor(budget: Budget, options: BudgetLedgerOptions = {}) {
    this.#budget = budget;
    this.#now = options.now ?? Date.now;
    this.#windowMs = budget.window_seconds * 1000;
  }

  get currency(): string {
    return this.#budget.currency;
  }

  get approvalTtlSeconds(): number {
    return this.#budget.approval_ttl_seconds;
  }

  /** Cost of a call under this budget's extractors. */
  extractCost(tool: string, args: Readonly<Record<string, unknown>>): CostExtraction {
    return extractCost(tool, args, this.#budget.cost_extractors);
  }

  /** Check every cap and hold the amount, in one synchronous step. */
  reserve(input: ReserveInput): ReserveResult {
    const amount = input.amountMinor;
    if (!isAmount(amount)) return { ok: false, code: "INVALID_AMOUNT", reason: "Amount must be a non-negative safe integer (minor units)" };
    const b = this.#budget;
    const cur = b.currency;
    if (amount > b.max_per_call_minor) {
      return {
        ok: false,
        code: "EXCEEDS_PER_CALL_CAP",
        reason: `${formatMinor(amount, cur)} exceeds the per-call cap of ${formatMinor(b.max_per_call_minor, cur)}`,
      };
    }
    const now = this.#now();
    this.#prune(now);
    const committedAndHeld = this.#spentTotal + this.#reservedTotal;
    if (committedAndHeld + amount > b.window_limit_minor) {
      const remaining = Math.max(0, b.window_limit_minor - committedAndHeld);
      return {
        ok: false,
        code: "BUDGET_EXHAUSTED",
        reason: `${formatMinor(amount, cur)} exceeds the remaining budget of ${formatMinor(remaining, cur)} (limit ${formatMinor(b.window_limit_minor, cur)} per ${b.window_seconds}s)`,
      };
    }
    const mandates = input.mandates ?? [];
    for (const m of mandates) {
      if (m.currency !== cur) {
        return { ok: false, code: "CURRENCY_MISMATCH", reason: `Delegation spend mandate is in ${m.currency}, but this budget is in ${cur}` };
      }
      if (amount > m.maxPerCallMinor) {
        return { ok: false, code: "MANDATE_EXCEEDED", reason: `${formatMinor(amount, cur)} exceeds the delegated per-call mandate of ${formatMinor(m.maxPerCallMinor, cur)}` };
      }
      const used = (this.#mandateSpent.get(m.key) ?? 0) + (this.#mandateReserved.get(m.key) ?? 0);
      if (used + amount > m.maxTotalMinor) {
        return {
          ok: false,
          code: "MANDATE_EXCEEDED",
          reason: `${formatMinor(amount, cur)} exceeds the delegated total mandate (${formatMinor(Math.max(0, m.maxTotalMinor - used), cur)} of ${formatMinor(m.maxTotalMinor, cur)} left)`,
        };
      }
    }

    // All checks passed: hold the amount (still inside the same synchronous step).
    const reservationId = randomUUID();
    const mandateKeys = [...new Set(mandates.map((m) => m.key))];
    this.#reservations.set(reservationId, { amountMinor: amount, mandateKeys });
    this.#reservedTotal += amount;
    for (const key of mandateKeys) this.#mandateReserved.set(key, (this.#mandateReserved.get(key) ?? 0) + amount);
    const threshold = b.approval_threshold_minor;
    return {
      ok: true,
      reservationId,
      requiresApproval: threshold !== undefined && amount > threshold,
      remainingMinor: b.window_limit_minor - this.#spentTotal - this.#reservedTotal,
    };
  }

  /** The call ran: turn the reservation into committed spend. Idempotent. */
  commit(reservationId: string): boolean {
    const r = this.#take(reservationId);
    if (r === undefined) return false;
    const now = this.#now();
    this.#spent.push({ at: now, amountMinor: r.amountMinor });
    this.#spentTotal += r.amountMinor;
    for (const key of r.mandateKeys) this.#mandateSpent.set(key, (this.#mandateSpent.get(key) ?? 0) + r.amountMinor);
    return true;
  }

  /** The call did not run: give the amount back. Idempotent (a no-op after commit). */
  release(reservationId: string): boolean {
    return this.#take(reservationId) !== undefined;
  }

  status(): BudgetStatus {
    this.#prune(this.#now());
    const b = this.#budget;
    return {
      currency: b.currency,
      windowLimitMinor: b.window_limit_minor,
      windowSeconds: b.window_seconds,
      spentMinor: this.#spentTotal,
      reservedMinor: this.#reservedTotal,
      remainingMinor: Math.max(0, b.window_limit_minor - this.#spentTotal - this.#reservedTotal),
      maxPerCallMinor: b.max_per_call_minor,
      approvalThresholdMinor: b.approval_threshold_minor ?? null,
    };
  }

  #take(reservationId: string): Reservation | undefined {
    const r = this.#reservations.get(reservationId);
    if (r === undefined) return undefined;
    this.#reservations.delete(reservationId);
    this.#reservedTotal -= r.amountMinor;
    for (const key of r.mandateKeys) {
      const left = (this.#mandateReserved.get(key) ?? 0) - r.amountMinor;
      if (left > 0) this.#mandateReserved.set(key, left);
      else this.#mandateReserved.delete(key);
    }
    return r;
  }

  #prune(now: number): void {
    const cutoff = now - this.#windowMs;
    let drop = 0;
    while (drop < this.#spent.length && (this.#spent[drop]?.at ?? 0) <= cutoff) {
      this.#spentTotal -= this.#spent[drop]?.amountMinor ?? 0;
      drop++;
    }
    if (drop > 0) this.#spent.splice(0, drop);
  }
}
