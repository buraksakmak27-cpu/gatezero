/**
 * Blast-radius circuit breaker and global kill-switch.
 *
 * Deterministic: time comes only from the injected clock; no I/O.
 *
 * - Kill-switch: `trip(reason, actor)` freezes every call until `reset`.
 * - Auto-trip: `max_consecutive_denies` denies in a row (prompt-injection
 *   probing, runaway loops) trip the breaker. It then stays open until a
 *   human resets it, or until `cooldown_seconds` pass if one is configured.
 * - Rate limits: sliding windows over admitted calls (`max_calls_per_minute`
 *   and per-tool-group `tool_limits`).
 *
 * Usage contract (the gateway follows it): call `check(tool)` first; if
 * allowed, evaluate the policy and call `recordDecision(effect, tool)` in the
 * SAME synchronous section, so concurrent calls cannot both pass a limit.
 * Every admitted call counts towards the rate limits, whatever its outcome.
 */
import { globMatch } from "../policy/glob.js";
import type { Limits } from "../policy/schema.js";

export type BreakerBlockCode = "KILL_SWITCH_ACTIVE" | "CIRCUIT_OPEN" | "RATE_LIMIT_EXCEEDED";

export type BreakerCheck =
  | { readonly allowed: true }
  | { readonly allowed: false; readonly code: BreakerBlockCode; readonly reason: string; readonly retryAfterSeconds?: number };

export type BreakerEffect = "allow" | "deny" | "require_approval";

export interface BreakerStatus {
  /** True while calls are blocked by the kill-switch or a tripped breaker. */
  readonly tripped: boolean;
  readonly manualKillSwitch: boolean;
  readonly reason: string | null;
  /** ISO time of the trip, or null. */
  readonly trippedAt: string | null;
  /** Who tripped it ("system" for automatic trips). */
  readonly actor: string | null;
  readonly consecutiveDenies: number;
  /** ISO time an automatic trip resets itself, or null if it stays latched. */
  readonly autoResetAt: string | null;
}

export type BreakerEvent =
  | { readonly type: "tripped"; readonly manual: boolean; readonly reason: string; readonly actor: string }
  | { readonly type: "reset"; readonly manual: boolean; readonly reason: string; readonly actor: string };

export interface CircuitBreakerOptions {
  /** Clock in epoch milliseconds (default `Date.now`). */
  readonly now?: () => number;
}

const SYSTEM_ACTOR = "system";

class SlidingWindow {
  readonly #times: number[] = [];
  #head = 0;
  constructor(
    readonly max: number,
    readonly windowMs: number,
  ) {}

  #prune(now: number): void {
    while (this.#head < this.#times.length && (this.#times[this.#head] ?? 0) <= now - this.windowMs) this.#head++;
    // Compact occasionally so memory stays bounded by `max`.
    if (this.#head > 1024 && this.#head * 2 > this.#times.length) {
      this.#times.splice(0, this.#head);
      this.#head = 0;
    }
  }

  /** null if another call fits, else seconds until the oldest call leaves the window. */
  retryAfter(now: number): number | null {
    this.#prune(now);
    if (this.#times.length - this.#head < this.max) return null;
    const oldest = this.#times[this.#head] ?? now;
    return Math.max(1, Math.ceil((oldest + this.windowMs - now) / 1000));
  }

  add(now: number): void {
    this.#prune(now);
    this.#times.push(now);
  }
}

interface ToolBucket {
  readonly patterns: readonly string[];
  readonly window: SlidingWindow;
}

export class CircuitBreaker {
  readonly #now: () => number;
  readonly #maxConsecutiveDenies: number | undefined;
  readonly #cooldownMs: number;
  readonly #global: SlidingWindow | undefined;
  readonly #buckets: readonly ToolBucket[];
  readonly #listeners = new Set<(event: BreakerEvent) => void>();

  #manual = false;
  #auto = false;
  #reason: string | null = null;
  #actor: string | null = null;
  #trippedAt: number | null = null;
  #consecutiveDenies = 0;

  constructor(limits: Limits = {}, options: CircuitBreakerOptions = {}) {
    this.#now = options.now ?? Date.now;
    this.#maxConsecutiveDenies = limits.max_consecutive_denies;
    this.#cooldownMs = (limits.cooldown_seconds ?? 0) * 1000;
    this.#global = limits.max_calls_per_minute !== undefined ? new SlidingWindow(limits.max_calls_per_minute, 60_000) : undefined;
    this.#buckets = (limits.tool_limits ?? []).map((l) => ({ patterns: [...l.tools], window: new SlidingWindow(l.max_calls, l.window_seconds * 1000) }));
  }

  /** May this call proceed? Pure check: records nothing (except lazy auto-reset after cooldown). */
  check(tool: string): BreakerCheck {
    const now = this.#now();
    const frozen = this.#frozen(now);
    if (frozen !== null) return frozen;

    const global = this.#global?.retryAfter(now) ?? null;
    if (global !== null && this.#global !== undefined) {
      return {
        allowed: false,
        code: "RATE_LIMIT_EXCEEDED",
        reason: `Rate limit: more than ${this.#global.max} calls per minute`,
        retryAfterSeconds: global,
      };
    }
    for (const bucket of this.#buckets) {
      if (!matches(bucket.patterns, tool)) continue;
      const retry = bucket.window.retryAfter(now);
      if (retry !== null) {
        return {
          allowed: false,
          code: "RATE_LIMIT_EXCEEDED",
          reason: `Rate limit: at most ${bucket.window.max} calls to [${bucket.patterns.join(", ")}] per ${bucket.window.windowMs / 1000}s`,
          retryAfterSeconds: retry,
        };
      }
    }
    return { allowed: true };
  }

  /**
   * Only the kill-switch / tripped-breaker part of `check` (no rate limits).
   * Used to re-check a call that already passed `check`, e.g. after a long
   * human approval.
   */
  checkFrozen(): BreakerCheck {
    return this.#frozen(this.#now()) ?? { allowed: true };
  }

  /** Record an admitted call's decision: counts it and tracks consecutive denies. */
  recordDecision(effect: BreakerEffect, tool: string): void {
    const now = this.#now();
    this.#global?.add(now);
    for (const bucket of this.#buckets) if (matches(bucket.patterns, tool)) bucket.window.add(now);

    if (effect !== "deny") {
      this.#consecutiveDenies = 0;
      return;
    }
    this.#consecutiveDenies++;
    const max = this.#maxConsecutiveDenies;
    if (max !== undefined && this.#consecutiveDenies >= max && !this.#auto) {
      this.#auto = true;
      this.#trippedAt ??= now;
      this.#reason ??= `${this.#consecutiveDenies} consecutive denied calls (max_consecutive_denies: ${max})`;
      this.#actor ??= SYSTEM_ACTOR;
      this.#emit({ type: "tripped", manual: false, reason: this.#reason, actor: SYSTEM_ACTOR });
    }
  }

  /** Manual global kill-switch: block every call until `reset`. */
  trip(reason: string, actor: string): BreakerStatus {
    const now = this.#now();
    this.#manual = true;
    this.#reason = reason;
    this.#actor = actor;
    this.#trippedAt = now;
    this.#emit({ type: "tripped", manual: true, reason, actor });
    return this.status();
  }

  /** Clear the manual kill-switch AND an automatic trip. */
  reset(actor: string): BreakerStatus {
    const wasBlocked = this.#manual || this.#auto;
    this.#clear();
    if (wasBlocked) this.#emit({ type: "reset", manual: true, reason: `Reset by ${actor}`, actor });
    return this.status();
  }

  status(): BreakerStatus {
    const now = this.#now();
    this.#frozen(now); // apply a due auto-reset first
    const blocked = this.#manual || this.#auto;
    return {
      tripped: blocked,
      manualKillSwitch: this.#manual,
      reason: blocked ? this.#reason : null,
      trippedAt: blocked && this.#trippedAt !== null ? new Date(this.#trippedAt).toISOString() : null,
      actor: blocked ? this.#actor : null,
      consecutiveDenies: this.#consecutiveDenies,
      autoResetAt:
        this.#auto && !this.#manual && this.#cooldownMs > 0 && this.#trippedAt !== null
          ? new Date(this.#trippedAt + this.#cooldownMs).toISOString()
          : null,
    };
  }

  /** Listen for trips and resets (e.g. to audit them). Returns an unsubscribe function. */
  subscribe(listener: (event: BreakerEvent) => void): () => void {
    this.#listeners.add(listener);
    return () => this.#listeners.delete(listener);
  }

  #frozen(now: number): BreakerCheck | null {
    if (this.#manual) {
      return { allowed: false, code: "KILL_SWITCH_ACTIVE", reason: `Kill-switch active (by ${this.#actor ?? "?"}): ${this.#reason ?? ""}` };
    }
    if (!this.#auto) return null;
    if (this.#cooldownMs > 0 && this.#trippedAt !== null) {
      const resetAt = this.#trippedAt + this.#cooldownMs;
      if (now >= resetAt) {
        const reason = this.#reason ?? "";
        this.#clear();
        this.#emit({ type: "reset", manual: false, reason: `Cooldown elapsed after: ${reason}`, actor: SYSTEM_ACTOR });
        return null;
      }
      return {
        allowed: false,
        code: "CIRCUIT_OPEN",
        reason: `Circuit breaker open: ${this.#reason ?? ""}`,
        retryAfterSeconds: Math.max(1, Math.ceil((resetAt - now) / 1000)),
      };
    }
    return { allowed: false, code: "CIRCUIT_OPEN", reason: `Circuit breaker open until manually reset: ${this.#reason ?? ""}` };
  }

  #clear(): void {
    this.#manual = false;
    this.#auto = false;
    this.#reason = null;
    this.#actor = null;
    this.#trippedAt = null;
    this.#consecutiveDenies = 0;
  }

  #emit(event: BreakerEvent): void {
    for (const listener of this.#listeners) {
      try {
        listener(event);
      } catch {
        // listeners must never affect enforcement
      }
    }
  }
}

function matches(patterns: readonly string[], tool: string): boolean {
  try {
    return patterns.some((p) => globMatch(p, tool));
  } catch {
    // Over-long tool name: count it against every bucket (fail-closed).
    return true;
  }
}
